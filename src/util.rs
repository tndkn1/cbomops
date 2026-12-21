//! 小さな共通関数 (期間・サイズの解析、原子的な書き込み、ログ、16 進・base64)

use anyhow::{Result, anyhow, bail};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

/// '90m' '6h' '1d' '2w' や数値 (秒) を秒数にする。空 / "0" / "off" は 0。
pub fn parse_duration(v: &str) -> Result<i64> {
    let s = v.trim();
    if s.is_empty() || s == "0" || s == "off" || s == "false" {
        return Ok(0);
    }
    let (num, unit) = match s.char_indices().find(|(_, c)| c.is_ascii_alphabetic()) {
        Some((i, _)) => (&s[..i], s[i..].trim()),
        None => (s, ""),
    };
    let mul = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 7 * 86400,
        _ => bail!("期間の書式が不正: {v:?} (例: 30m, 6h, 1d, 2w)"),
    };
    let n: f64 = num.trim().parse().map_err(|_| anyhow!("期間の書式が不正: {v:?} (例: 30m, 6h, 1d, 2w)"))?;
    Ok((n * mul as f64) as i64)
}

/// '4G' '512M' '1MiB' や数値 (バイト) をバイト数にする。空 / "0" は 0 (無制限)。
pub fn parse_size(v: &str) -> Result<u64> {
    let s = v.trim();
    if s.is_empty() || s == "0" || s == "off" {
        return Ok(0);
    }
    let up = s.to_ascii_uppercase();
    let up = up.trim_end_matches('B').trim_end_matches('I');
    let (num, mul) = match up.chars().last() {
        Some('K') => (&up[..up.len() - 1], 1u64 << 10),
        Some('M') => (&up[..up.len() - 1], 1 << 20),
        Some('G') => (&up[..up.len() - 1], 1 << 30),
        Some('T') => (&up[..up.len() - 1], 1 << 40),
        _ => (up, 1),
    };
    let n: f64 = num.trim().parse().map_err(|_| anyhow!("サイズの書式が不正: {v:?} (例: 512K, 1M)"))?;
    Ok((n * mul as f64) as u64)
}

pub fn fmt_duration(sec: f64) -> String {
    let s = sec as i64;
    if s >= 86400 && s % 86400 == 0 {
        format!("{}d", s / 86400)
    } else if s < 120 {
        format!("{s}s")
    } else if s < 7200 {
        format!("{}m", s / 60)
    } else if s < 2 * 86400 {
        format!("{:.1}h", s as f64 / 3600.0)
    } else {
        format!("{:.1}d", s as f64 / 86400.0)
    }
}

pub fn now_ts() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// UTC の ISO 8601 (秒まで)。状態 DB に書く形
pub fn iso(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0).map(|t| t.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()).unwrap_or_default()
}

pub fn parse_iso(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s.trim()).ok().map(|t| t.timestamp())
}

pub fn local_date(ts: i64) -> String {
    local(ts, "%Y-%m-%d")
}

pub fn local(ts: i64, fmt: &str) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(ts, 0).single().map(|t| t.format(fmt).to_string()).unwrap_or_default()
}

pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".tmp-{}-{}", std::process::id(), path.file_name().unwrap().to_string_lossy()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all().ok();
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    Ok(())
}

/// ファイル名に使える形にする
pub fn safe_name(s: &str) -> String {
    let mut out = String::new();
    let mut us = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || "._@+-".contains(c) {
            out.push(c);
            us = false;
        } else if !us {
            out.push('_');
            us = true;
        }
    }
    let t = out.trim_matches('_').to_string();
    if t.is_empty() { "_".into() } else { t }
}

/// Python の fnmatch.fnmatch と同じく `*` が `/` にも一致する glob
pub fn fnmatch(name: &str, pat: &str) -> bool {
    fn m(n: &[char], p: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| m(&n[i..], &p[1..])),
            Some('?') => !n.is_empty() && m(&n[1..], &p[1..]),
            Some('[') => {
                let Some(end) = p.iter().skip(1).position(|&c| c == ']').map(|i| i + 1) else {
                    return n.first() == Some(&'[') && m(&n[1..], &p[1..]);
                };
                let Some(&c) = n.first() else { return false };
                let set = &p[1..end];
                let (neg, set) = if set.first() == Some(&'!') { (true, &set[1..]) } else { (false, set) };
                let mut hit = false;
                let mut i = 0;
                while i < set.len() {
                    if i + 2 < set.len() && set[i + 1] == '-' {
                        hit |= set[i] <= c && c <= set[i + 2];
                        i += 3;
                    } else {
                        hit |= set[i] == c;
                        i += 1;
                    }
                }
                hit != neg && m(&n[1..], &p[end + 1..])
            }
            Some(&c) => n.first() == Some(&c) && m(&n[1..], &p[1..]),
        }
    }
    let n: Vec<char> = name.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    m(&n, &p)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(b))
}

/// 標準の base64 (空白は読み飛ばす)
pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// KEY=VALUE 形式のファイルを読み、未設定の環境変数だけを埋める (systemd の EnvironmentFile 互換)
/// 秘密のファイルを持ち主以外も読み書きできるなら、その権限 (下 9 ビット)。ないファイルや 0600 などは None
pub fn loose_secret_mode(path: &str) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (m & 0o077 != 0).then_some(m)
}

pub fn load_env_file(path: &str) {
    let Ok(text) = std::fs::read_to_string(path) else { return };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim().trim_start_matches("export ").trim();
        let mut v = v.trim();
        if v.len() >= 2 && (v.starts_with('"') && v.ends_with('"') || v.starts_with('\'') && v.ends_with('\'')) {
            v = &v[1..v.len() - 1];
        }
        if std::env::var_os(k).is_none() {
            // SAFETY: 起動直後、スレッドを作る前に呼ぶ
            unsafe { std::env::set_var(k, v) };
        }
    }
}

// ------------------------------------------------------------------ ログ
struct Logger {
    verbose: bool,
    file: Mutex<Option<std::fs::File>>,
}

impl log::Log for Logger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= if self.verbose { log::Level::Debug } else { log::Level::Info }
    }
    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) || !r.target().starts_with("cbomops") {
            return;
        }
        let line = format!(
            "{} {} {}\n",
            chrono::Local::now().format("%Y-%m-%dT%H:%M:%S"),
            match r.level() {
                log::Level::Error => "ERROR",
                log::Level::Warn => "WARNING",
                log::Level::Info => "INFO",
                _ => "DEBUG",
            },
            r.args()
        );
        let _ = std::io::stderr().write_all(line.as_bytes());
        if let Some(f) = self.file.lock().unwrap().as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
    }
    fn flush(&self) {}
}

static LOGGER: std::sync::OnceLock<Logger> = std::sync::OnceLock::new();

pub fn setup_logging(verbose: bool) {
    let l = LOGGER.get_or_init(|| Logger { verbose, file: Mutex::new(None) });
    let _ = log::set_logger(l);
    log::set_max_level(if verbose { log::LevelFilter::Debug } else { log::LevelFilter::Info });
}

/// 以後のログをファイルにも書く
pub fn log_to_file(path: &Path) {
    if let Some(l) = LOGGER.get() {
        if let Some(d) = path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            *l.file.lock().unwrap() = Some(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("secrets.env");
        let ps = p.to_string_lossy().into_owned();
        assert_eq!(loose_secret_mode(&ps), None, "ないファイルは警告しない");
        std::fs::write(&p, "SLACK_WEBHOOK_URL=x\n").unwrap();
        for (mode, want) in
            [(0o600, None), (0o400, None), (0o640, Some(0o640)), (0o644, Some(0o644)), (0o606, Some(0o606))]
        {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(loose_secret_mode(&ps), want, "{mode:o}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1d").unwrap(), 86400);
        assert_eq!(parse_duration("90m").unwrap(), 5400);
        assert_eq!(parse_duration("2w").unwrap(), 14 * 86400);
        assert_eq!(parse_duration("30").unwrap(), 30);
        assert_eq!(parse_duration("off").unwrap(), 0);
        assert!(parse_duration("1y").is_err());
        assert_eq!(fmt_duration(86400.0), "1d");
        assert_eq!(fmt_duration(95.0), "95s");
        assert_eq!(fmt_duration(600.0), "10m");
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1M").unwrap(), 1 << 20);
        assert_eq!(parse_size("512K").unwrap(), 512 << 10);
        assert_eq!(parse_size("2MiB").unwrap(), 2 << 20);
        assert_eq!(parse_size("100").unwrap(), 100);
    }

    #[test]
    fn globbing() {
        assert!(fnmatch("/etc/ssl/certs/a.pem", "/etc/ssl/*"));
        assert!(fnmatch("CERT-EXPIRING", "CERT-*"));
        assert!(fnmatch("a1", "a[0-9]"));
        assert!(!fnmatch("ab", "a[0-9]"));
        assert!(fnmatch("x", "[!y]"));
    }

    #[test]
    fn base64() {
        assert_eq!(b64decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(b64decode("aGVs\nbG8").unwrap(), b"hello");
    }

    #[test]
    fn names() {
        assert_eq!(safe_name("/home/alice/work"), "home_alice_work");
        assert_eq!(safe_name("127.0.0.1:443"), "127.0.0.1_443");
    }
}
