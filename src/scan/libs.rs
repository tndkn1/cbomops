//! OS パッケージの中の暗号ライブラリ (openssl / openssh / gnutls ...) の版

use crate::asset::{self, Asset};
use anyhow::Result;
use regex::Regex;

/// (family, パッケージ名の正規表現)
const FAMILIES: &[(&str, &str)] = &[
    ("openssl", r"^(openssl|openssl-libs|openssl3?-libs|libssl\d[\d.]*(t64)?|libssl)$"),
    ("openssh", r"^openssh(-server|-client|-clients)?$"),
    ("gnutls", r"^(gnutls|libgnutls\d+(t64)?)$"),
    ("libgcrypt", r"^(libgcrypt|libgcrypt\d+(t64)?)$"),
    ("nss", r"^(nss|libnss3(t64)?)$"),
    ("nettle", r"^(nettle|libnettle\d+(t64)?)$"),
    ("libsodium", r"^(libsodium|libsodium\d+(t64)?)$"),
    ("mbedtls", r"^(mbedtls|libmbedtls\d+(t64)?|libmbedcrypto\d+(t64)?)$"),
    ("wolfssl", r"^(wolfssl|libwolfssl\d+(t64)?)$"),
    ("liboqs", r"^(liboqs|liboqs\d+(t64)?)$"),
    ("python-cryptography", r"^python3?\d*-cryptography$"),
    ("java", r"^(openjdk-\d+-jre-headless|java-\d+(\.\d+)*-openjdk-headless)$"),
];

/// "1:9.6p1-3ubuntu13.5" → "9.6p1"、"3.0.7-27.el9" → "3.0.7"
pub fn upstream(v: &str) -> String {
    let v = v.split_once(':').map(|(e, r)| if e.chars().all(|c| c.is_ascii_digit()) { r } else { v }).unwrap_or(v);
    v.split('-').next().unwrap_or(v).split('+').next().unwrap_or(v).to_string()
}

pub fn scan() -> Result<Vec<Asset>> {
    let (mgr, pkgs) = crate::host::packages()?;
    let re: Vec<(&str, Regex)> = FAMILIES.iter().map(|(f, r)| (*f, Regex::new(r).unwrap())).collect();
    let mut out = vec![];
    for (name, ver) in pkgs {
        let base = name.split(':').next().unwrap_or(&name); // dpkg の name:arch
        if let Some((fam, _)) = re.iter().find(|(_, r)| r.is_match(base)) {
            if out.iter().any(|a: &Asset| a.package.as_deref() == Some(base)) {
                continue;
            }
            out.push(Asset {
                kind: asset::LIB.into(),
                id: format!("{mgr}:{base}"),
                name: base.into(),
                location: format!("{mgr}:{base}"),
                package: Some(base.into()),
                version: Some(ver.clone()),
                family: Some((*fam).into()),
                ..Default::default()
            });
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// 版を数の並びにする ("9.6p1" → [9, 6, 1]、"3.0.13" → [3, 0, 13])
pub fn vnums(v: &str) -> Vec<u32> {
    v.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect()
}

pub fn version_lt(v: &str, than: &[u32]) -> bool {
    let n = vnums(v);
    for (i, t) in than.iter().enumerate() {
        let x = n.get(i).copied().unwrap_or(0);
        if x != *t {
            return x < *t;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(upstream("1:9.6p1-3ubuntu13.5"), "9.6p1");
        assert_eq!(upstream("3.0.7-27.el9"), "3.0.7");
        assert_eq!(upstream("3.5.1"), "3.5.1");
        assert!(version_lt("3.0.13", &[3, 5]));
        assert!(!version_lt("3.5.0", &[3, 5]));
        assert!(version_lt("9.6p1", &[9, 9]));
        assert!(!version_lt("10.0p2", &[9, 9]));
    }

    #[test]
    fn families() {
        let re = Regex::new(FAMILIES[0].1).unwrap();
        for n in ["openssl", "libssl3", "libssl3t64", "libssl1.1", "openssl-libs"] {
            assert!(re.is_match(n), "{n}");
        }
        assert!(!re.is_match("libssl-dev"));
    }
}
