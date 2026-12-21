//! 設定ファイルの暗号に関わる項目 (sshd / nginx / apache / crypto-policies / openssl.cnf)

use super::Ctx;
use crate::asset::{self, Asset};
use crate::host::{hpath, unhpath};
use std::path::{Path, PathBuf};

fn conf(kind: &str, directive: &str, value: &str, path: &str, line: usize) -> Asset {
    let loc = format!("{path}:{line}");
    Asset {
        kind: asset::CONF.into(),
        id: format!("{loc}#{directive}"),
        name: format!("{kind} {directive}"),
        location: loc,
        config_kind: Some(kind.into()),
        directive: Some(directive.into()),
        value: Some(value.trim().into()),
        ..Default::default()
    }
}

/// 読めなかった設定ファイル・ディレクトリは ctx に記録する (置いていないものは記録しない)
pub fn scan(kinds: &[String], ctx: &Ctx) -> Vec<Asset> {
    let all = kinds.is_empty();
    let on = |k: &str| all || kinds.iter().any(|x| x == k);
    let mut out = vec![];
    if on("sshd") {
        out.extend(sshd(ctx));
    }
    if on("nginx") {
        out.extend(nginx(ctx));
    }
    if on("apache") {
        out.extend(apache(ctx));
    }
    if on("crypto-policies") {
        out.extend(crypto_policies(ctx));
    }
    if on("openssl") {
        out.extend(openssl_cnf(ctx));
    }
    out
}

// ------------------------------------------------------------------ sshd
const SSHD_KEYS: &[&str] = &[
    "Ciphers",
    "MACs",
    "KexAlgorithms",
    "HostKeyAlgorithms",
    "PubkeyAcceptedAlgorithms",
    "PubkeyAcceptedKeyTypes",
    "CASignatureAlgorithms",
    "HostKey",
    "RequiredRSASize",
];

pub fn sshd(ctx: &Ctx) -> Vec<Asset> {
    let mut out = vec![];
    let mut seen = std::collections::HashSet::new();
    // exists() は権限がないときも false になるので、開いてみて NotFound かどうかで分ける
    sshd_file(&hpath("/etc/ssh/sshd_config"), &mut out, &mut seen, 0, ctx);
    out
}

/// sshd は最初に現れた値が有効 (HostKey は複数可)。Match 以降は全体の設定ではないので読まない
fn sshd_file(
    p: &Path,
    out: &mut Vec<Asset>,
    seen: &mut std::collections::HashSet<String>,
    depth: u32,
    ctx: &Ctx,
) -> bool {
    let Some(text) = read_text(p, ctx) else { return false };
    let hp = unhpath(p);
    for (n, line) in text.lines().enumerate() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        let (k, v) = match l.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, v)) => (k, v.trim().trim_start_matches('=').trim()),
            None => continue,
        };
        if k.eq_ignore_ascii_case("Match") {
            return true;
        }
        if k.eq_ignore_ascii_case("Include") && depth < 8 {
            for pat in v.split_whitespace() {
                let pat = if pat.starts_with('/') { pat.to_string() } else { format!("/etc/ssh/{pat}") };
                let mut files: Vec<PathBuf> = vec![];
                for r in glob::glob(&hpath(&pat).to_string_lossy()).into_iter().flatten() {
                    match r {
                        Ok(f) => files.push(f),
                        Err(e) => ctx.read_failed(e.path(), e.error()),
                    }
                }
                files.sort();
                for f in files {
                    if sshd_file(&f, out, seen, depth + 1, ctx) {
                        return true;
                    }
                }
            }
            continue;
        }
        if let Some(key) = SSHD_KEYS.iter().find(|x| x.eq_ignore_ascii_case(k)) {
            let canon = if *key == "PubkeyAcceptedKeyTypes" { "PubkeyAcceptedAlgorithms" } else { key };
            if canon == "HostKey" || seen.insert(canon.to_string()) {
                out.push(conf("sshd", canon, v, &hp, n + 1));
            }
        }
    }
    false
}

// ------------------------------------------------------------------ nginx / apache
fn walk_conf(root: &str, pred: &dyn Fn(&Path) -> bool, ctx: &Ctx) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut stack = vec![hpath(root)];
    while let Some(d) = stack.pop() {
        let rd = match std::fs::read_dir(&d) {
            Ok(rd) => rd,
            Err(e) => {
                ctx.read_failed(&d, &e);
                continue;
            }
        };
        for e in rd {
            let e = match e {
                Ok(e) => e,
                Err(err) => {
                    ctx.read_failed(&d, &err);
                    continue;
                }
            };
            let p = e.path();
            // sites-enabled は symlink のことが多いので辿る (ディレクトリの symlink は辿らない)
            let m = match std::fs::metadata(&p) {
                Ok(m) => m,
                Err(err) => {
                    ctx.read_failed(&p, &err);
                    continue;
                }
            };
            if m.is_dir() {
                if !e.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                    stack.push(p);
                }
            } else if m.is_file() && pred(&p) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// 設定ファイルを読む。読めなければ ctx に記録する (置いていないものは記録しない)
fn read_text(p: &Path, ctx: &Ctx) -> Option<String> {
    match std::fs::read_to_string(p) {
        Ok(t) => Some(t),
        Err(e) => {
            ctx.read_failed(p, &e);
            None
        }
    }
}

fn is_conf(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.ends_with(".conf") || s.contains("/sites-enabled/") || s.contains("/conf-enabled/")
}

/// "directive value;" 形式 (nginx)。値は複数行にまたがってよい
pub fn nginx_directives(text: &str, names: &[&str]) -> Vec<(String, String, usize)> {
    let mut out = vec![];
    let lines: Vec<String> = text.lines().map(|l| strip_hash_comment(l).to_string()).collect();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].trim_start();
        let word: String = l.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if names.contains(&word.as_str()) && l[word.len()..].starts_with(char::is_whitespace) {
            let start = i;
            let mut val = l[word.len()..].to_string();
            while !val.contains(';') && i + 1 < lines.len() {
                i += 1;
                val.push(' ');
                val.push_str(&lines[i]);
            }
            let v = val.split(';').next().unwrap_or("").trim().trim_matches(['"', '\'']).to_string();
            out.push((word, v, start + 1));
        }
        i += 1;
    }
    out
}

fn strip_hash_comment(l: &str) -> &str {
    // 引用符の中の # は残す
    let mut q: Option<char> = None;
    for (i, c) in l.char_indices() {
        match (q, c) {
            (None, '"' | '\'') => q = Some(c),
            (Some(x), y) if x == y => q = None,
            (None, '#') => return &l[..i],
            _ => {}
        }
    }
    l
}

const NGINX_KEYS: &[&str] = &["ssl_protocols", "ssl_ciphers", "ssl_ecdh_curve", "ssl_conf_command", "ssl_dhparam"];

pub fn nginx(ctx: &Ctx) -> Vec<Asset> {
    let mut out = vec![];
    for p in walk_conf("/etc/nginx", &is_conf, ctx) {
        let Some(text) = read_text(&p, ctx) else { continue };
        for (k, v, n) in nginx_directives(&text, NGINX_KEYS) {
            out.push(conf("nginx", &k, &v, &unhpath(&p), n));
        }
    }
    out
}

const APACHE_KEYS: &[&str] = &["SSLProtocol", "SSLCipherSuite", "SSLOpenSSLConfCmd", "SSLHonorCipherOrder"];

pub fn apache(ctx: &Ctx) -> Vec<Asset> {
    let mut out = vec![];
    for root in ["/etc/apache2", "/etc/httpd"] {
        for p in walk_conf(root, &is_conf, ctx) {
            let Some(text) = read_text(&p, ctx) else { continue };
            for (n, line) in text.lines().enumerate() {
                let l = line.trim();
                if l.starts_with('#') {
                    continue;
                }
                let mut it = l.splitn(2, char::is_whitespace);
                let k = it.next().unwrap_or("");
                if let Some(key) = APACHE_KEYS.iter().find(|x| x.eq_ignore_ascii_case(k)) {
                    let v = it.next().unwrap_or("").trim().trim_matches('"');
                    out.push(conf("apache", key, v, &unhpath(&p), n + 1));
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------------ crypto-policies / openssl.cnf
pub fn crypto_policies(ctx: &Ctx) -> Vec<Asset> {
    let p = hpath("/etc/crypto-policies/config");
    let Some(text) = read_text(&p, ctx) else { return vec![] };
    text.lines()
        .enumerate()
        .find(|(_, l)| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .map(|(n, l)| vec![conf("crypto-policies", "policy", l.trim(), "/etc/crypto-policies/config", n + 1)])
        .unwrap_or_default()
}

const OPENSSL_KEYS: &[&str] = &["MinProtocol", "CipherString", "Ciphersuites", "Groups", "SignatureAlgorithms"];

pub fn openssl_cnf(ctx: &Ctx) -> Vec<Asset> {
    let mut out = vec![];
    let mut seen = std::collections::HashSet::new();
    for f in [
        "/etc/ssl/openssl.cnf",
        "/etc/pki/tls/openssl.cnf",
        "/usr/lib/ssl/openssl.cnf",
        "/etc/crypto-policies/back-ends/opensslcnf.config",
    ] {
        let p = hpath(f);
        let real = match std::fs::canonicalize(&p) {
            Ok(r) => r,
            Err(e) => {
                ctx.read_failed(&p, &e);
                continue;
            }
        };
        if !seen.insert(real) {
            continue;
        }
        let Some(text) = read_text(&p, ctx) else { continue };
        for (n, line) in text.lines().enumerate() {
            let l = line.split('#').next().unwrap_or("").trim();
            let Some((k, v)) = l.split_once('=') else { continue };
            if let Some(key) = OPENSSL_KEYS.iter().find(|x| x.eq_ignore_ascii_case(k.trim())) {
                out.push(conf("openssl", key, v, f, n + 1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_parse() {
        let t = "server {\n  ssl_protocols TLSv1 TLSv1.2; # old\n  # ssl_ciphers RC4;\n  ssl_ciphers \"HIGH:!aNULL:\n     !MD5\";\n}\n";
        let d = nginx_directives(t, NGINX_KEYS);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0], ("ssl_protocols".into(), "TLSv1 TLSv1.2".into(), 2));
        assert_eq!(d[1].0, "ssl_ciphers");
        assert!(d[1].1.starts_with("HIGH:!aNULL:"));
        assert_eq!(d[1].2, 4);
    }
}
