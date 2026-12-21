//! TLS エンドポイントの調査。openssl s_client で接続し、応じるプロトコル・弱い暗号スイート・
//! 耐量子の鍵交換・証明書チェーンを調べる。

use super::{Ctx, files};
use crate::asset::{self, Asset};
use anyhow::{Result, anyhow, bail};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// `tools.openssl_conf: builtin` で s_client に渡す設定。
/// システムの暗号ポリシー (MinProtocol など) を読まず、さらに RHEL 9 系の openssl が
/// `OPENSSL_CONF=/dev/null` でも禁じている SHA1 の署名を許す (TLS 1.0/1.1 の手順に要る)。
/// 上流の openssl はこの項目を知らないが、読み飛ばすだけで害はない
pub const PERMISSIVE_CONF: &str = "\
openssl_conf = cbomops_init
[cbomops_init]
alg_section = cbomops_alg
[cbomops_alg]
rh-allow-sha1-signatures = yes
";

/// 一時ディレクトリに置く OpenSSL の設定ファイル。捨てるときに消す
pub struct TempConf(PathBuf);

impl TempConf {
    pub fn write(content: &str) -> Result<TempConf> {
        use std::os::unix::fs::OpenOptionsExt;
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "cbomops-openssl-{}-{}.cnf",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        // 既にある (誰かが置いた) ファイルやリンクには書かない
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        let t = TempConf(path);
        f.write_all(content.as_bytes())?;
        Ok(t)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempConf {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// "host:port" / "[v6]:port" → (host, port)
pub fn parse_endpoint(s: &str) -> Result<(String, u16)> {
    let s = s.trim().trim_start_matches("tls://").trim_start_matches("https://");
    let (h, p) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or_else(|| anyhow!("[v6]:port の形にする: {s:?}"))?;
        (h, p)
    } else {
        s.rsplit_once(':').ok_or_else(|| anyhow!("host:port の形にする: {s:?}"))?
    };
    let port: u16 = p.trim_end_matches('/').parse().map_err(|_| anyhow!("ポートが不正: {s:?}"))?;
    if h.is_empty() {
        bail!("ホストがない: {s:?}");
    }
    Ok((h.to_string(), port))
}

pub fn endpoint_name(h: &str, p: u16) -> String {
    if h.contains(':') { format!("[{h}]:{p}") } else { format!("{h}:{p}") }
}

pub struct Prober {
    pub openssl: String,
    /// s_client に渡す OPENSSL_CONF (None ならシステムの設定のまま)
    pub conf: Option<String>,
    pub timeout: Duration,
    pub ssl3: bool,
    /// builtin のときの設定ファイル (conf はこれを指す)
    _tmp: Option<TempConf>,
}

impl Prober {
    pub fn new(openssl: &str, conf: &str, timeout: Duration) -> Result<Prober> {
        let bin = if openssl.is_empty() { "openssl" } else { openssl };
        let path = crate::host::which(bin).ok_or_else(|| anyhow!("openssl が見つからない ({bin})"))?;
        let help = Command::new(&path).args(["s_client", "-help"]).stdin(Stdio::null()).output()?;
        let h = String::from_utf8_lossy(&help.stderr).to_string() + &String::from_utf8_lossy(&help.stdout);
        let (conf, tmp) = match conf {
            "system" => (None, None),
            "builtin" | "" => {
                let t = TempConf::write(PERMISSIVE_CONF)?;
                (Some(t.path().to_string_lossy().into_owned()), Some(t))
            }
            other => (Some(other.to_string()), None),
        };
        Ok(Prober { openssl: path.to_string_lossy().into(), conf, timeout, ssl3: h.contains("-ssl3"), _tmp: tmp })
    }

    /// s_client を 1 回動かす。(stdout, stderr)
    fn run(&self, host: &str, port: u16, args: &[&str]) -> Result<(String, String)> {
        let mut c = Command::new(&self.openssl);
        if let Some(cf) = &self.conf {
            c.env("OPENSSL_CONF", cf);
        }
        c.arg("s_client").arg("-connect").arg(endpoint_name(host, port));
        if host.parse::<std::net::IpAddr>().is_err() {
            c.args(["-servername", host]);
        }
        c.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut ch = c.spawn()?;
        let mut so = ch.stdout.take().unwrap();
        let mut se = ch.stderr.take().unwrap();
        let t1 = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = so.read_to_string(&mut s);
            s
        });
        let t2 = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = se.read_to_string(&mut s);
            s
        });
        let t0 = Instant::now();
        loop {
            if ch.try_wait()?.is_some() {
                break;
            }
            if t0.elapsed() > self.timeout {
                let _ = ch.kill();
                let _ = ch.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok((t1.join().unwrap_or_default(), t2.join().unwrap_or_default()))
    }

    /// 接続できたら (プロトコル, 暗号スイート)
    fn handshake(&self, host: &str, port: u16, args: &[&str]) -> Result<Option<Hs>> {
        let (out, err) = self.run(host, port, args)?;
        Ok(parse_handshake(&out, &err))
    }

    pub fn probe(&self, host: &str, port: u16, ctx: &Ctx) -> Result<Option<Vec<Asset>>> {
        let name = endpoint_name(host, port);
        let loc = format!("tls://{name}");
        let mut verify_args = vec!["-showcerts"];
        let sni_host = host.parse::<std::net::IpAddr>().is_err();
        if sni_host {
            verify_args.extend(["-verify_hostname", host]);
        }
        let (out, err) = self.run(host, port, &verify_args)?;
        let Some(hs) = parse_handshake(&out, &err) else {
            return Ok(None);
        };
        let mut ep = Asset {
            kind: asset::TLS.into(),
            id: name.clone(),
            name: name.clone(),
            location: loc.clone(),
            negotiated_protocol: Some(hs.protocol.clone()),
            negotiated_cipher: Some(hs.cipher.clone()),
            negotiated_group: hs.group.clone(),
            verify: verify_result(&out),
            ..Default::default()
        };
        // 応じるプロトコル
        let mut versions = vec![];
        if self.ssl3 {
            versions.push(("SSLv3", "-ssl3"));
        } else {
            ep.untested.push("SSLv3 (ローカルの openssl が非対応)".into());
        }
        versions.extend([("TLSv1", "-tls1"), ("TLSv1.1", "-tls1_1"), ("TLSv1.2", "-tls1_2"), ("TLSv1.3", "-tls1_3")]);
        for (v, flag) in versions {
            ctx.check()?;
            let mut a = vec![flag];
            if v != "TLSv1.3" {
                a.extend(["-cipher", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"]);
            }
            let (o, e) = self.run(host, port, &a)?;
            let hs_v = parse_handshake(&o, &e);
            log::debug!("{name} {v}: {:?} {}", hs_v, e.lines().last().unwrap_or(""));
            match hs_v {
                Some(h) if h.protocol == v => ep.protocols.push(v.into()),
                _ if e.contains("no protocols available") || e.contains("unknown option") => {
                    ep.untested.push(format!("{v} (ローカルの openssl が非対応)"))
                }
                _ => {}
            }
        }
        // 弱い暗号スイート (TLS 1.2 以下)
        if ep.protocols.iter().any(|p| p != "TLSv1.3") {
            let mut list = String::from("RC4:3DES:DES:NULL:EXPORT:aNULL:eNULL:MD5:IDEA:SEED:RC2");
            for _ in 0..10 {
                ctx.check()?;
                let cs = format!("{list}:@SECLEVEL=0");
                match self.handshake(host, port, &["-no_tls1_3", "-cipher", &cs])? {
                    Some(h) if !h.cipher.is_empty() => {
                        list += &format!(":!{}", h.cipher);
                        ep.weak_ciphers.push(h.cipher);
                    }
                    _ => break,
                }
            }
        }
        // 耐量子 (ハイブリッド) 鍵交換
        if ep.protocols.iter().any(|p| p == "TLSv1.3") {
            if hs.group.as_deref().is_some_and(asset::pq_group) {
                ep.pq_groups.push(hs.group.clone().unwrap());
            }
            for g in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"] {
                if ep.pq_groups.iter().any(|x| x == g) {
                    continue;
                }
                ctx.check()?;
                let (o, e) = self.run(host, port, &["-tls1_3", "-groups", g])?;
                if e.contains("Failed to set groups") || e.contains("Error with command") || e.contains("unknown group")
                {
                    if !ep.untested.iter().any(|u| u.starts_with("耐量子")) {
                        ep.untested.push("耐量子の鍵交換 (ローカルの openssl が ML-KEM 非対応。3.5 以上が必要)".into());
                    }
                    break;
                }
                if parse_handshake(&o, &e).is_some() {
                    ep.pq_groups.push(g.into());
                }
            }
        }
        let mut out_assets = vec![ep];
        // 証明書の id は指紋を含むので、更新されれば別の資産になる (古いものの検出は解消する)
        out_assets.extend(files::from_pem(out.as_bytes(), &loc, None));
        Ok(Some(out_assets))
    }
}

#[derive(Debug, PartialEq)]
pub struct Hs {
    pub protocol: String,
    pub cipher: String,
    pub group: Option<String>,
}

pub fn parse_handshake(out: &str, _err: &str) -> Option<Hs> {
    // "New, TLSv1.0, Cipher is X" の版は暗号スイートの版 (SSL_CIPHER_get_version) なので使わず、
    // "Protocol: TLSv1.1" / SSL-Session の "Protocol  : TLSv1.1" を使う
    let mut proto = None;
    let mut cipher = None;
    let mut group = None;
    for l in out.lines() {
        let l = l.trim();
        if let Some(rest) = l.strip_prefix("New, ") {
            if let Some((_, c)) = rest.split_once(", Cipher is ")
                && c != "(NONE)"
            {
                cipher = Some(c.trim().to_string());
            }
        } else if let Some(p) = l.strip_prefix("Protocol").map(|x| x.trim_start()).and_then(|x| x.strip_prefix(':')) {
            let p = p.trim();
            if proto.is_none() && !p.is_empty() {
                proto = Some(if p == "TLSv1.0" { "TLSv1".to_string() } else { p.to_string() });
            }
        } else if let Some(g) = l.strip_prefix("Negotiated TLS1.3 group:") {
            group = Some(g.trim().to_string());
        } else if let Some(k) = l.strip_prefix("Server Temp Key:").or_else(|| l.strip_prefix("Peer Temp Key:"))
            && group.is_none()
        {
            // "X25519, 253 bits" / "ECDH, prime256v1, 256 bits" / "DH, 2048 bits"
            let parts: Vec<&str> = k.split(',').map(str::trim).collect();
            group = Some(match parts.as_slice() {
                ["ECDH", c, ..] => c.to_string(),
                ["DH", b] => format!("DH {b}"),
                [g, ..] => g.to_string(),
                _ => k.trim().to_string(),
            });
        }
    }
    Some(Hs { protocol: proto?, cipher: cipher?, group })
}

fn verify_result(out: &str) -> Option<String> {
    out.lines().rev().find_map(|l| {
        let r = l.trim().strip_prefix("Verify return code:")?.trim();
        Some(if r.starts_with("0 ") { "ok".into() } else { r.to_string() })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        assert_eq!(parse_endpoint("example.com:443").unwrap(), ("example.com".into(), 443));
        assert_eq!(parse_endpoint("[::1]:8443").unwrap(), ("::1".into(), 8443));
        assert_eq!(parse_endpoint("https://a.example:443/").unwrap(), ("a.example".into(), 443));
        assert!(parse_endpoint("example.com").is_err());
        assert_eq!(endpoint_name("::1", 443), "[::1]:443");
    }

    #[test]
    fn handshake_lines() {
        let out = "CONNECTED(00000003)\nNegotiated TLS1.3 group: X25519MLKEM768\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\nVerify return code: 18 (self-signed certificate)\n";
        let h = parse_handshake(out, "").unwrap();
        assert_eq!(h.protocol, "TLSv1.3");
        assert_eq!(h.group.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(verify_result(out).as_deref(), Some("18 (self-signed certificate)"));
        let o11 = "New, TLSv1.0, Cipher is ECDHE-ECDSA-AES256-SHA\nProtocol: TLSv1.1\n    Protocol  : TLSv1.1\n";
        assert_eq!(parse_handshake(o11, "").unwrap().protocol, "TLSv1.1");
        let o10 = "New, TLSv1.0, Cipher is ECDHE-ECDSA-AES256-SHA\n    Protocol  : TLSv1\n";
        assert_eq!(parse_handshake(o10, "").unwrap().protocol, "TLSv1");
        let out2 = "Server Temp Key: ECDH, prime256v1, 256 bits\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\n    Protocol  : TLSv1.2\nVerify return code: 0 (ok)\n";
        let h2 = parse_handshake(out2, "").unwrap();
        assert_eq!(h2.group.as_deref(), Some("prime256v1"));
        assert_eq!(verify_result(out2).as_deref(), Some("ok"));
        assert!(parse_handshake("New, (NONE), Cipher is (NONE)\n", "").is_none());
    }
}
