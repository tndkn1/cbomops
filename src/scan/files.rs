//! ファイルの中の証明書・鍵・DH パラメータ・SSH 公開鍵を探す

use super::{Ctx, der};
use crate::asset::{self, Asset};
use crate::util::{b64decode, fnmatch, sha256_hex};
use anyhow::{Result, bail};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub const KEYSTORE: &str = "keystore";
pub const PARAMS: &str = "parameters";

/// ルートを走査するときに必ず外すもの
pub const SYSTEM_EXCLUDES: [&str; 6] = ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/lib/docker"];

/// 中身を見ない拡張子 (大きい・暗号資産を含まないもの)
const SKIP_EXT: &[&str] = &[
    "so", "a", "o", "ko", "gz", "xz", "bz2", "zst", "zip", "jar", "war", "whl", "png", "jpg", "jpeg", "gif", "svg",
    "ico", "pyc", "mo", "woff", "woff2", "ttf", "otf", "mp3", "mp4", "pdf", "deb", "rpm", "iso", "img", "qcow2",
    "sqlite", "db", "rlib", "rmeta", "class", "wasm", "html", "css", "js", "map", "md", "rst",
];
/// PEM を含んでいなくても DER として読んでみる拡張子
const DER_EXT: &[&str] = &["der", "cer", "crt"];
/// 先頭 4KB に PEM がなくても全体を読む拡張子
const EMBED_EXT: &[&str] = &["ovpn", "conf", "cnf", "yaml", "yml", "json", "toml", "ini", "properties", "env"];
const KEYSTORE_EXT: &[(&str, &str)] =
    &[("p12", "pkcs12"), ("pfx", "pkcs12"), ("jks", "jks"), ("keystore", "jks"), ("bcfks", "bcfks")];

pub struct FileOpts<'a> {
    pub exclude: &'a [String],
    pub max_size: u64,
    pub max_files: u64,
    pub follow_symlinks: bool,
}

/// root (ホスト上のパス) の下を調べる
pub fn scan_tree(root: &str, o: &FileOpts, ctx: &Ctx) -> Result<Vec<Asset>> {
    let mut out = vec![];
    let mut count = 0u64;
    let mut stack = vec![crate::host::hpath(root)];
    let root_is_slash = root.trim_end_matches('/').is_empty();
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                ctx.read_failed(&dir, &e);
                continue;
            }
        };
        let mut entries = vec![];
        for e in rd {
            match e {
                Ok(e) => entries.push(e),
                Err(e) => ctx.read_failed(&dir, &e),
            }
        }
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let hp = crate::host::unhpath(&p);
            if o.exclude.iter().any(|x| fnmatch(&hp, x) || hp == *x || hp.starts_with(&format!("{x}/")))
                || (root_is_slash && SYSTEM_EXCLUDES.iter().any(|x| hp == *x))
                || ctx.data_dir_host.as_deref().is_some_and(|d| hp == d)
            {
                continue;
            }
            let ft = match e.file_type() {
                Ok(ft) => ft,
                Err(err) => {
                    ctx.read_failed(&p, &err);
                    continue;
                }
            };
            if ft.is_symlink() && !o.follow_symlinks {
                continue;
            }
            let meta = match if ft.is_symlink() { std::fs::metadata(&p) } else { e.metadata() } {
                Ok(m) => m,
                // リンク先がない (壊れたリンク) のは NotFound なので記録されない
                Err(err) => {
                    ctx.read_failed(&p, &err);
                    continue;
                }
            };
            if meta.is_dir() {
                // リポジトリの履歴 (.git) は見ない
                if !ft.is_symlink() && e.file_name() != ".git" {
                    stack.push(p);
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            count += 1;
            if o.max_files > 0 && count > o.max_files {
                bail!("ファイル数が max_files ({}) を超えた。path_glob で分けるか exclude を足す", o.max_files);
            }
            if count.is_multiple_of(512) {
                ctx.check()?;
            }
            if meta.len() == 0 || (o.max_size > 0 && meta.len() > o.max_size) {
                continue;
            }
            out.extend(scan_file(&p, &hp, &meta, o.max_size, o.follow_symlinks, ctx));
        }
    }
    Ok(out)
}

fn ext_of(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

/// 1 ファイルを調べる。hp はホスト上のパス、seen は辿ったときに見たメタデータ。
/// 中身は open_checked で開いた fd から max_size (0 なら開いたときの大きさ) までしか読まない。
/// 開けない・読めないものは ctx に記録する (不完全なスキャンとして扱う)
pub fn scan_file(p: &Path, hp: &str, seen: &std::fs::Metadata, max_size: u64, follow: bool, ctx: &Ctx) -> Vec<Asset> {
    let ext = ext_of(p);
    if SKIP_EXT.contains(&ext.as_str()) {
        return vec![];
    }
    if let Some((_, fmt)) = KEYSTORE_EXT.iter().find(|(e, _)| *e == ext) {
        return vec![Asset {
            kind: KEYSTORE.into(),
            id: hp.into(),
            name: file_name(hp),
            location: hp.into(),
            format: Some((*fmt).into()),
            mode: Some(seen.permissions().mode() & 0o7777),
            error: Some("中身は調べない (パスワードで保護されている)".into()),
            ..Default::default()
        }];
    }
    let Some((mut f, meta)) = open_checked(p, seen, follow, ctx) else { return vec![] };
    if meta.len() == 0 || (max_size > 0 && meta.len() > max_size) {
        return vec![];
    }
    let limit = if max_size > 0 { max_size } else { meta.len() };
    // 先頭だけを読んで、暗号資産を含みそうなものだけを全部読む
    let mut data = match read_up_to(&mut f, 4096.min(limit)) {
        Ok(d) => d,
        Err(e) => {
            ctx.read_failed(p, &e);
            return vec![];
        }
    };
    let fname = file_name(hp);
    let has_pem = memfind(&data, b"-----BEGIN ").is_some();
    let ssh_pub = ext == "pub" || fname.starts_with("authorized_keys");
    let is_der = DER_EXT.contains(&ext.as_str()) && data.first() == Some(&0x30);
    // 設定ファイルに埋め込まれた PEM (OpenVPN の <ca> など) は先頭 4KB より後ろにあることがある
    let embed = EMBED_EXT.contains(&ext.as_str()) && meta.len() > 4096 && !data.contains(&0);
    if !(has_pem || ssh_pub || is_der || embed) {
        return vec![];
    }
    let full = if meta.len() as usize > data.len() {
        match read_up_to(&mut f, limit - data.len() as u64) {
            Ok(rest) => {
                data.extend(rest);
                data
            }
            Err(e) => {
                ctx.read_failed(p, &e);
                return vec![];
            }
        }
    } else {
        data
    };
    let mode = meta.permissions().mode() & 0o7777;
    let mut out = vec![];
    if memfind(&full, b"-----BEGIN ").is_some() {
        out.extend(from_pem(&full, hp, Some(mode)));
    } else if is_der && let Some(a) = cert_asset(&full, hp, 0, 1) {
        out.push(a);
    }
    if ssh_pub {
        out.extend(ssh_pubkeys(&String::from_utf8_lossy(&full), hp));
    }
    for a in &mut out {
        if a.kind != asset::PRIVKEY {
            a.mode = None;
        }
    }
    out
}

fn file_name(hp: &str) -> String {
    hp.rsplit('/').next().unwrap_or(hp).to_string()
}

/// 辿ったときに見たファイルと同じ普通のファイルであることを、開いた fd の側で確かめる。
/// 辿ってから開くまでの間に、シンボリックリンク・FIFO・デバイスや別のファイルに差し替えられていたら開かない
/// (root で一般ユーザーのディレクトリを走査するため。FIFO で止まる、/dev/zero で読み続ける、リンク先を読む、を防ぐ)
/// 開けないもの (権限など) は ctx に記録する。差し替えは読み取りの失敗ではないので記録しない
fn open_checked(
    p: &Path,
    seen: &std::fs::Metadata,
    follow: bool,
    ctx: &Ctx,
) -> Option<(std::fs::File, std::fs::Metadata)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // O_NONBLOCK: FIFO に差し替えられても open で止まらない (普通のファイルの読み込みには効かない)
    let mut flags = libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    if !follow {
        flags |= libc::O_NOFOLLOW;
    }
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(flags).open(p) {
        Ok(f) => f,
        // O_NOFOLLOW で開けない (ELOOP) のは、辿ったあとにシンボリックリンクへ差し替えられたもの
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            log::debug!("辿ったあとに差し替えられたので読まない: {}", p.display());
            return None;
        }
        Err(e) => {
            ctx.read_failed(p, &e);
            return None;
        }
    };
    let m = match f.metadata() {
        Ok(m) => m,
        Err(e) => {
            ctx.read_failed(p, &e);
            return None;
        }
    };
    if !m.is_file() || m.dev() != seen.dev() || m.ino() != seen.ino() {
        log::debug!("辿ったあとに差し替えられたので読まない: {}", p.display());
        return None;
    }
    Some((f, m))
}

/// 開いたファイルの続きを最大 n バイト読む
fn read_up_to(f: &mut std::fs::File, n: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = Vec::with_capacity(n.min(1 << 16) as usize);
    f.take(n).read_to_end(&mut buf)?;
    Ok(buf)
}

fn memfind(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

pub struct PemBlock {
    pub label: String,
    pub headers: Vec<(String, String)>,
    pub der: Option<Vec<u8>>,
}

pub fn pem_blocks(data: &[u8]) -> Vec<PemBlock> {
    let text = String::from_utf8_lossy(data);
    let mut out = vec![];
    let mut rest: &str = &text;
    while let Some(i) = rest.find("-----BEGIN ") {
        let after = &rest[i + 11..];
        let Some(j) = after.find("-----") else { break };
        let label = after[..j].to_string();
        let body_start = &after[j + 5..];
        let end_marker = format!("-----END {label}-----");
        let Some(k) = body_start.find(&end_marker) else { break };
        let body = &body_start[..k];
        let mut headers = vec![];
        let mut b64 = String::new();
        for line in body.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            if let Some((hk, hv)) = l.split_once(':')
                && b64.is_empty()
                && !hk.contains(' ')
            {
                headers.push((hk.trim().to_string(), hv.trim().to_string()));
                continue;
            }
            b64.push_str(l);
        }
        out.push(PemBlock { label, headers, der: b64decode(&b64) });
        rest = &body_start[k + end_marker.len()..];
    }
    out
}

/// PEM を含むデータから資産を作る。location はホスト上のパスか tls://host:port
pub fn from_pem(data: &[u8], location: &str, mode: Option<u32>) -> Vec<Asset> {
    let blocks = pem_blocks(data);
    let ncert = blocks.iter().filter(|b| b.label.ends_with("CERTIFICATE") && !b.label.contains("REQUEST")).count();
    let mut out = vec![];
    let mut ci = 0;
    let mut ki = 0;
    for b in &blocks {
        let Some(der_) = &b.der else { continue };
        let lbl = b.label.as_str();
        match lbl {
            "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => {
                if let Some(a) = cert_asset(der_, location, ci, ncert) {
                    out.push(a);
                }
                ci += 1;
            }
            "PRIVATE KEY"
            | "ENCRYPTED PRIVATE KEY"
            | "RSA PRIVATE KEY"
            | "EC PRIVATE KEY"
            | "DSA PRIVATE KEY"
            | "OPENSSH PRIVATE KEY" => {
                let enc_hdr = b.headers.iter().any(|(k, v)| k == "Proc-Type" && v.contains("ENCRYPTED"));
                let (info, enc) = match lbl {
                    "PRIVATE KEY" => (der::pkcs8(der_), false),
                    "ENCRYPTED PRIVATE KEY" => (None, true),
                    "RSA PRIVATE KEY" if enc_hdr => {
                        (Some(der::KeyInfo { algorithm: "RSA".into(), ..Default::default() }), true)
                    }
                    "RSA PRIVATE KEY" => (der::pkcs1_rsa(der_), false),
                    "EC PRIVATE KEY" if enc_hdr => {
                        (Some(der::KeyInfo { algorithm: "EC".into(), ..Default::default() }), true)
                    }
                    "EC PRIVATE KEY" => (der::sec1_ec(der_), false),
                    "DSA PRIVATE KEY" if enc_hdr => {
                        (Some(der::KeyInfo { algorithm: "DSA".into(), ..Default::default() }), true)
                    }
                    "DSA PRIVATE KEY" => (der::dsa_private(der_), false),
                    _ => match der::openssh_private(der_) {
                        Some((k, e)) => (Some(k), e),
                        None => (None, false),
                    },
                };
                out.push(key_asset(asset::PRIVKEY, info, enc, location, ki, lbl, mode));
                ki += 1;
            }
            "PUBLIC KEY" | "RSA PUBLIC KEY" => {
                let info = if lbl == "PUBLIC KEY" { der::spki(der_) } else { der::pkcs1_rsa_pub(der_) };
                out.push(key_asset(asset::PUBKEY, info, false, location, ki, lbl, None));
                ki += 1;
            }
            "DH PARAMETERS" | "X9.42 DH PARAMETERS" => {
                let bits = der::expect(der_, der::SEQ)
                    .and_then(|(s, _)| der::expect(s, der::INT))
                    .map(|(p, _)| der::int_bits(p));
                out.push(Asset {
                    kind: PARAMS.into(),
                    id: format!("{location}#dh{ki}"),
                    name: file_name(location),
                    location: location.into(),
                    format: Some("pem".into()),
                    algorithm: Some("DH".into()),
                    key_bits: bits,
                    ..Default::default()
                });
                ki += 1;
            }
            _ => {}
        }
    }
    out
}

fn key_asset(
    kind: &str,
    info: Option<der::KeyInfo>,
    encrypted: bool,
    location: &str,
    idx: usize,
    label: &str,
    mode: Option<u32>,
) -> Asset {
    let (alg, bits, curve, err) = match info {
        Some(k) => (Some(k.algorithm), k.bits, k.curve, None),
        None if encrypted => (None, None, None, Some("暗号化されているため種類を判別できない".into())),
        None => (None, None, None, Some(format!("{label} を解析できない"))),
    };
    Asset {
        kind: kind.into(),
        id: if idx == 0 { location.into() } else { format!("{location}#{idx}") },
        name: file_name(location),
        location: location.into(),
        format: Some(if label.starts_with("OPENSSH") { "openssh".into() } else { "pem".into() }),
        algorithm: alg,
        key_bits: bits,
        curve,
        encrypted: (kind == asset::PRIVKEY).then_some(encrypted),
        mode,
        error: err,
        ..Default::default()
    }
}

/// DER の証明書 1 枚
pub fn cert_asset(der_: &[u8], location: &str, idx: usize, bundle: usize) -> Option<Asset> {
    use x509_parser::prelude::*;
    let fp = sha256_hex(der_);
    let (_, c) = match X509Certificate::from_der(der_) {
        Ok(x) => x,
        Err(e) => {
            return Some(Asset {
                kind: asset::CERT.into(),
                id: format!("{location}#{idx}"),
                name: file_name(location),
                location: location.into(),
                fingerprint: Some(fp),
                error: Some(format!("証明書を解析できない: {e}")),
                ..Default::default()
            });
        }
    };
    let key = der::spki(c.public_key().raw).unwrap_or_default();
    let subject = c.subject().to_string();
    let cn = c
        .subject()
        .iter_common_name()
        .next()
        .and_then(|x| x.as_str().ok())
        .map(String::from)
        .unwrap_or_else(|| if subject.is_empty() { file_name(location) } else { subject.clone() });
    let mut san = vec![];
    if let Ok(Some(ext)) = c.subject_alternative_name() {
        for g in &ext.value.general_names {
            match g {
                GeneralName::DNSName(d) => san.push(d.to_string()),
                GeneralName::IPAddress(ip) => san.push(match ip.len() {
                    4 => std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
                    16 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*ip).unwrap()).to_string(),
                    _ => continue,
                }),
                _ => {}
            }
        }
    }
    Some(Asset {
        kind: asset::CERT.into(),
        id: format!("{location}#{}", &fp[..16]),
        name: cn,
        location: location.into(),
        format: Some("x509".into()),
        algorithm: Some(key.algorithm).filter(|s| !s.is_empty()),
        key_bits: key.bits,
        curve: key.curve,
        signature_algorithm: Some(der::sig_alg(&c.signature_algorithm.algorithm.to_id_string())),
        subject: Some(subject),
        issuer: Some(c.issuer().to_string()),
        serial: Some(c.raw_serial_as_string()),
        not_before: Some(c.validity().not_before.timestamp()),
        not_after: Some(c.validity().not_after.timestamp()),
        fingerprint: Some(fp),
        is_ca: c.is_ca(),
        self_signed: c.subject().as_raw() == c.issuer().as_raw(),
        san,
        bundle_size: Some(bundle),
        chain_index: Some(idx),
        ..Default::default()
    })
}

/// authorized_keys / *.pub の各行
pub fn ssh_pubkeys(text: &str, location: &str) -> Vec<Asset> {
    let mut out = vec![];
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = l.split_whitespace().collect();
        // authorized_keys は先頭にオプションが付くことがある
        let Some(i) =
            toks.iter().position(|t| t.starts_with("ssh-") || t.starts_with("ecdsa-sha2-") || t.starts_with("sk-"))
        else {
            continue;
        };
        let Some(blob) = toks.get(i + 1).and_then(|b| b64decode(b)) else { continue };
        let Some(k) = der::ssh_pub_blob(&blob) else { continue };
        let comment = toks.get(i + 2..).map(|c| c.join(" ")).unwrap_or_default();
        out.push(Asset {
            kind: asset::PUBKEY.into(),
            id: format!("{location}:{}", n + 1),
            name: if comment.is_empty() { file_name(location) } else { format!("{} ({comment})", file_name(location)) },
            location: format!("{location}:{}", n + 1),
            format: Some("ssh".into()),
            algorithm: Some(k.algorithm),
            key_bits: k.bits,
            curve: k.curve,
            ..Default::default()
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/files").join(name)
    }

    fn scan(p: &Path, seen: &std::fs::Metadata, max_size: u64) -> Vec<Asset> {
        scan_errs(p, seen, max_size).0
    }

    /// 資産と、ctx に記録された読み取りの失敗
    fn scan_errs(p: &Path, seen: &std::fs::Metadata, max_size: u64) -> (Vec<Asset>, Vec<String>) {
        let ctx = Ctx::default();
        let out = scan_file(p, &p.to_string_lossy(), seen, max_size, false, &ctx);
        (out, ctx.read_errors.take())
    }

    /// 止まったら試験が終わらないので、別のスレッドで動かして時間を区切る
    fn within_5s<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(5)).expect("5 秒で終わらなかった (FIFO で止まっている)")
    }

    #[test]
    fn reads_regular_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pem");
        std::fs::copy(fixture("expired.crt"), &p).unwrap();
        let seen = std::fs::symlink_metadata(&p).unwrap();
        assert_eq!(scan(&p, &seen, 1 << 20).len(), 1);
    }

    #[test]
    fn skips_file_swapped_for_symlink() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pem");
        std::fs::copy(fixture("expired.crt"), &p).unwrap();
        let seen = std::fs::symlink_metadata(&p).unwrap();
        // 辿ったあとにリンクに差し替える (リンク先は別の証明書)
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(fixture("soon.crt"), &p).unwrap();
        let (out, errs) = scan_errs(&p, &seen, 1 << 20);
        assert!(out.is_empty());
        assert!(errs.is_empty(), "差し替えは読み取りの失敗として記録しない: {errs:?}");
    }

    #[test]
    fn records_unopenable_file() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root は権限があっても開けてしまう
        }
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pem");
        std::fs::copy(fixture("expired.crt"), &p).unwrap();
        let seen = std::fs::symlink_metadata(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let (out, errs) = scan_errs(&p, &seen, 1 << 20);
        assert!(out.is_empty());
        assert_eq!(errs.len(), 1, "開けないファイルは不完全なスキャンとして記録する");
    }

    #[test]
    fn skips_file_swapped_for_fifo_without_blocking() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pem");
        std::fs::copy(fixture("expired.crt"), &p).unwrap();
        let seen = std::fs::symlink_metadata(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        let c = std::ffi::CString::new(p.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let out = within_5s(move || scan(&p, &seen, 1 << 20).len());
        assert_eq!(out, 0);
    }

    #[test]
    fn skips_file_grown_past_max_size() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.pem");
        std::fs::copy(fixture("expired.crt"), &p).unwrap();
        let seen = std::fs::symlink_metadata(&p).unwrap();
        // 同じファイル (inode) のまま、辿ったあとに大きくなった
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        std::io::Write::write_all(&mut f, &vec![b'x'; 8192]).unwrap();
        assert!(scan(&p, &seen, 4096).is_empty());
    }
}
