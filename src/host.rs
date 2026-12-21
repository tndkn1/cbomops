//! ホストの情報 (ホスト名、パッケージ、待ち受けポート) と、host_root の扱い、低負荷化

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

static ROOT: OnceLock<String> = OnceLock::new();

/// 調べるホストのルート (コンテナでホストの / を /host にマウントしたとき /host)
pub fn set_root(r: &str) {
    let r = r.trim_end_matches('/');
    let _ = ROOT.set(if r.is_empty() { "/".into() } else { r.into() });
}

pub fn root() -> &'static str {
    ROOT.get().map(String::as_str).unwrap_or("/")
}

/// ホスト上のパス → このプロセスから見えるパス
pub fn hpath(p: &str) -> PathBuf {
    match root() {
        "/" => PathBuf::from(p),
        r => PathBuf::from(format!("{r}/{}", p.trim_start_matches('/'))),
    }
}

/// このプロセスから見えるパス → ホスト上のパス
pub fn unhpath(p: &Path) -> String {
    let s = p.to_string_lossy();
    match root() {
        "/" => s.into_owned(),
        r => match s.strip_prefix(r) {
            Some("") => "/".into(),
            Some(rest) if rest.starts_with('/') => rest.into(),
            _ => s.into_owned(),
        },
    }
}

pub fn hostname() -> String {
    for p in [hpath("/etc/hostname"), PathBuf::from("/proc/sys/kernel/hostname")] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let s = s.trim();
            if !s.is_empty() {
                return s.into();
            }
        }
    }
    "localhost".into()
}

/// os-release の PRETTY_NAME
pub fn os_name() -> String {
    for p in ["/etc/os-release", "/usr/lib/os-release"] {
        if let Ok(s) = std::fs::read_to_string(hpath(p)) {
            for l in s.lines() {
                if let Some(v) = l.strip_prefix("PRETTY_NAME=") {
                    return v.trim_matches('"').into();
                }
            }
        }
    }
    String::new()
}

/// 自分 (と以後の子プロセス) の CPU / IO の優先度を下げる
pub fn lower_priority(nice: i32, ionice: &str) {
    // SAFETY: 自プロセスの属性を変えるだけ
    unsafe {
        if nice > 0 {
            libc::setpriority(libc::PRIO_PROCESS, 0, nice.min(19));
        }
        let class = match ionice {
            "idle" => 3,
            "best-effort" => 2,
            _ => return,
        };
        // ioprio_set(IOPRIO_WHO_PROCESS, 0, class << 13 | data)
        let prio = (class << 13) | if class == 2 { 7 } else { 0 };
        libc::syscall(libc::SYS_ioprio_set, 1, 0, prio);
    }
}

// ------------------------------------------------------------------ パッケージ
/// インストール済みのパッケージ (名前, 版)。dpkg か rpm のどちらか
pub fn packages() -> Result<(String, Vec<(String, String)>)> {
    let root = root();
    let dpkg_dir = hpath("/var/lib/dpkg/status");
    if dpkg_dir.exists() && which("dpkg-query").is_some() {
        let mut c = Command::new("dpkg-query");
        if root != "/" {
            c.arg(format!("--admindir={}", hpath("/var/lib/dpkg").display()));
        }
        c.args(["-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n"]);
        let out = c.output()?;
        if !out.status.success() {
            bail!("dpkg-query が失敗: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        let list = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let mut it = l.split('\t');
                let st = it.next()?;
                let (n, v) = (it.next()?, it.next()?);
                st.starts_with("ii").then(|| (n.to_string(), v.to_string()))
            })
            .collect();
        return Ok(("dpkg".into(), list));
    }
    let rpmdb = ["/var/lib/rpm", "/usr/lib/sysimage/rpm"].iter().any(|p| hpath(p).exists());
    if rpmdb && which("rpm").is_some() {
        let mut c = Command::new("rpm");
        if root != "/" {
            c.args(["--root", root]);
        }
        c.args(["-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"]);
        let out = c.output()?;
        if !out.status.success() {
            bail!("rpm が失敗: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        let list = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let (n, v) = l.split_once('\t')?;
                Some((n.to_string(), v.trim_start_matches("0:").to_string()))
            })
            .collect();
        return Ok(("rpm".into(), list));
    }
    bail!("dpkg / rpm のパッケージ DB が見つからない")
}

pub fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return p.exists().then_some(p);
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).map(|d| d.join(name)).find(|p| {
            use std::os::unix::fs::PermissionsExt;
            p.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
        })
    })
}

// ------------------------------------------------------------------ 待ち受けポート
/// /proc/net/tcp{,6} から LISTEN 中の (アドレス, ポート)。0.0.0.0 / :: は 127.0.0.1 / ::1 にする
pub fn listening_tcp() -> Vec<(String, u16)> {
    let mut out = vec![];
    for (f, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        for l in text.lines().skip(1) {
            let cols: Vec<&str> = l.split_whitespace().collect();
            if cols.len() < 4 || cols[3] != "0A" {
                continue;
            }
            if let Some(a) = parse_proc_addr(cols[1], v6)
                && !out.contains(&a)
            {
                out.push(a);
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    // 同じポートを v4 と v6 の両方で待っているなら v4 だけを調べる
    let mut seen = std::collections::HashSet::new();
    out.retain(|(h, p)| {
        let any = h == "127.0.0.1" || h == "::1";
        !any || seen.insert(*p)
    });
    out
}

fn parse_proc_addr(s: &str, v6: bool) -> Option<(String, u16)> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let host = if !v6 {
        let n = u32::from_str_radix(a, 16).ok()?;
        let ip = std::net::Ipv4Addr::from(n.swap_bytes());
        if ip.is_unspecified() { "127.0.0.1".into() } else { ip.to_string() }
    } else {
        if a.len() != 32 {
            return None;
        }
        let mut b = [0u8; 16];
        for i in 0..4 {
            let w = u32::from_str_radix(&a[i * 8..i * 8 + 8], 16).ok()?.swap_bytes();
            b[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        let ip = std::net::Ipv6Addr::from(b);
        if ip.is_unspecified() {
            "::1".into()
        } else if let Some(v4) = ip.to_ipv4_mapped() {
            if v4.is_unspecified() { "127.0.0.1".into() } else { v4.to_string() }
        } else {
            ip.to_string()
        }
    };
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_addr() {
        assert_eq!(parse_proc_addr("0100007F:01BB", false), Some(("127.0.0.1".into(), 443)));
        assert_eq!(parse_proc_addr("00000000:0016", false), Some(("127.0.0.1".into(), 22)));
        assert_eq!(parse_proc_addr("00000000000000000000000000000000:1F90", true), Some(("::1".into(), 8080)));
        assert_eq!(parse_proc_addr("00000000000000000000000001000000:0050", true), Some(("::1".into(), 80)));
    }
}
