//! cbomops 自身の CBOM (examples/self_cbom)

#[path = "../examples/self_cbom/model.rs"]
mod model;

use std::collections::BTreeSet;

const TREE: &str = "cbomops v0.1.0 (/src)\naws-lc-rs v1.0.0\naws-lc-sys v0.1.0\nhmac v0.13.0\nrustls v0.23.0\n\
                    rustls-webpki v0.103.0\nsha2 v0.11.0\nsha2 v0.11.0 (*)\nx509-parser v0.18.0\nstring v1.0.0\n";

#[test]
fn lists_tls_and_every_reference_resolves() {
    let b = model::build(TREE).unwrap();
    let comps = b["components"].as_array().unwrap();
    let refs: Vec<&str> = comps.iter().map(|c| c["bom-ref"].as_str().unwrap()).collect();
    let set: BTreeSet<&str> = refs.iter().copied().collect();
    assert_eq!(refs.len(), set.len(), "bom-ref が重なっている");
    for want in ["crypto/protocol/tls-1.2", "crypto/protocol/tls-1.3", "crypto/algorithm/X25519MLKEM768"] {
        assert!(set.contains(want), "{want} がない");
    }
    let proto = |c: &serde_json::Value| c["cryptoProperties"]["protocolProperties"].clone();
    for p in comps.iter().map(proto).filter(|p| !p.is_null()) {
        let suites = p["cipherSuites"].as_array().unwrap();
        let used = suites.iter().flat_map(|s| s["algorithms"].as_array().unwrap());
        for r in used.chain(p["cryptoRefArray"].as_array().unwrap()) {
            assert!(set.contains(r.as_str().unwrap()), "{r} の部品がない");
        }
    }
    let tls12 = comps.iter().find(|c| c["bom-ref"] == "crypto/protocol/tls-1.2").unwrap();
    let pqc = tls12.to_string();
    assert!(!pqc.contains("ML_DSA") && !pqc.contains("MLKEM"), "TLS 1.2 に PQC の方式がある");
    for d in b["dependencies"].as_array().unwrap() {
        for r in ["provides", "dependsOn"].iter().filter_map(|k| d[*k].as_array()).flatten() {
            assert!(set.contains(r.as_str().unwrap()), "{r} の部品がない");
        }
    }
}

#[test]
fn lists_key_derivation_and_signature_hashes() {
    let b = model::build(TREE).unwrap();
    let comps = b["components"].as_array().unwrap();
    let find = |r: &str| comps.iter().find(|c| c["bom-ref"] == r).unwrap_or_else(|| panic!("{r} がない"));
    let primitive = |n: &str| {
        find(&format!("crypto/algorithm/{n}"))["cryptoProperties"]["algorithmProperties"]["primitive"].clone()
    };
    for (n, p) in [
        ("HKDF-SHA-256", "kdf"),
        ("HKDF-SHA-384", "kdf"),
        ("TLS12-PRF-SHA-256", "kdf"),
        ("TLS12-PRF-SHA-384", "kdf"),
        ("HMAC-SHA-256", "mac"),
        ("HMAC-SHA-384", "mac"),
        ("SHA-512", "hash"),
    ] {
        assert_eq!(primitive(n), p, "{n}");
    }
    // 鍵の導出は TLS の版で違う
    assert!(!find("crypto/protocol/tls-1.2").to_string().contains("HKDF"));
    assert!(!find("crypto/protocol/tls-1.3").to_string().contains("TLS12-PRF"));

    let deps = b["dependencies"].as_array().unwrap();
    let dep = |r: &str| deps.iter().find(|d| d["ref"] == r).unwrap_or_else(|| panic!("{r} の依存がない"));
    for s in ["RSA_PSS_SHA512", "ECDSA_NISTP521_SHA512", "ED25519"] {
        let d = dep(&format!("crypto/algorithm/{s}"));
        assert_eq!(d["dependsOn"], serde_json::json!(["crypto/algorithm/SHA-512"]), "{s}");
    }
    // TLS の HMAC は hmac クレートではなく AWS-LC が実装する
    let lc = dep("pkg:cargo/aws-lc-rs@1.0.0").to_string();
    for n in ["HKDF-SHA-384", "HMAC-SHA-256", "HMAC-SHA-384", "SHA-512"] {
        assert!(lc.contains(&format!("crypto/algorithm/{n}\"")), "{n}");
    }
}

#[test]
fn unclassified_or_missing_crypto_crate_is_error() {
    for name in ["ring", "aes-gcm", "native-tls", "ed25519-dalek"] {
        let e = model::build(&format!("{TREE}{name} v1.0.0\n")).unwrap_err().to_string();
        assert!(e.contains(name), "{e}");
    }
    let e = model::build(&TREE.replace("hmac v0.13.0\n", "")).unwrap_err().to_string();
    assert!(e.contains("hmac"), "{e}");
    assert!(model::build("").is_err());
}
