//! 暗号資産 → CycloneDX 1.6 の CBOM (cryptographic-asset)

use crate::asset::{self, Asset, Quantum, quantum};
use crate::scan::files;
use crate::util::iso;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn props(unit: &str, a: &Asset, extra: &[(&str, String)]) -> Value {
    let mut v =
        vec![json!({"name": "cbomops:unit", "value": unit}), json!({"name": "cbomops:location", "value": a.location})];
    for (k, x) in extra {
        v.push(json!({"name": format!("cbomops:{k}"), "value": x}));
    }
    if let Some(e) = &a.error {
        v.push(json!({"name": "cbomops:error", "value": e}));
    }
    Value::Array(v)
}

/// 鍵・署名アルゴリズムの部品 (bom-ref → 部品)
struct Algos(BTreeMap<String, Value>);

impl Algos {
    fn key(&mut self, a: &Asset) -> Option<String> {
        let alg = a.algorithm.as_deref()?;
        let param = a.curve.clone().or(a.key_bits.map(|b| b.to_string()));
        let name = match &param {
            Some(p) => format!("{alg}-{p}"),
            None => alg.to_string(),
        };
        let r = format!("crypto/algorithm/{name}");
        let primitive = if alg.starts_with("ML-KEM") || alg == "X25519" || alg == "X448" || alg == "DH" {
            if alg.starts_with("ML-KEM") { "kem" } else { "key-agree" }
        } else if alg == "RSA" {
            "pke"
        } else {
            "signature"
        };
        let level = match quantum(alg) {
            Quantum::Vulnerable => Some(0),
            _ => None,
        };
        let mut ap = json!({"primitive": primitive, "executionEnvironment": "software-plain-ram"});
        if let Some(c) = &a.curve {
            ap["curve"] = json!(c);
        } else if let Some(b) = a.key_bits {
            ap["parameterSetIdentifier"] = json!(b.to_string());
        }
        if let Some(l) = level {
            ap["nistQuantumSecurityLevel"] = json!(l);
        }
        self.0.entry(r.clone()).or_insert_with(|| {
            json!({"type": "cryptographic-asset", "bom-ref": r, "name": name,
                   "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap}})
        });
        Some(r)
    }

    fn sig(&mut self, s: &str) -> String {
        let r = format!("crypto/algorithm/{s}");
        let mut ap = json!({"primitive": "signature", "executionEnvironment": "software-plain-ram"});
        let low = s.to_ascii_lowercase();
        if low.contains("rsa") || low.contains("ecdsa") || low.contains("dsa-with") || low.starts_with("ed") {
            ap["nistQuantumSecurityLevel"] = json!(0);
        }
        self.0.entry(r.clone()).or_insert_with(|| {
            json!({"type": "cryptographic-asset", "bom-ref": r, "name": s,
                   "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap}})
        });
        r
    }
}

pub fn build(host: &str, units: &[(String, Vec<Asset>)], now: i64) -> Value {
    let mut algos = Algos(BTreeMap::new());
    let mut comps = vec![];
    for (unit, assets) in units {
        for a in assets {
            let bref = format!("{unit}/{}", a.id);
            let c = match a.kind.as_str() {
                asset::CERT => {
                    let mut cp = json!({"certificateFormat": "X.509"});
                    if let Some(s) = &a.subject {
                        cp["subjectName"] = json!(s);
                    }
                    if let Some(s) = &a.issuer {
                        cp["issuerName"] = json!(s);
                    }
                    if let Some(t) = a.not_before {
                        cp["notValidBefore"] = json!(iso(t));
                    }
                    if let Some(t) = a.not_after {
                        cp["notValidAfter"] = json!(iso(t));
                    }
                    if let Some(s) = &a.signature_algorithm {
                        cp["signatureAlgorithmRef"] = json!(algos.sig(s));
                    }
                    if let Some(k) = algos.key(a) {
                        cp["subjectPublicKeyRef"] = json!(k);
                    }
                    let mut extra = vec![];
                    if let Some(f) = &a.fingerprint {
                        extra.push(("sha256", f.clone()));
                    }
                    if a.is_ca {
                        extra.push(("ca", "true".into()));
                    }
                    if !a.san.is_empty() {
                        extra.push(("san", a.san.join(",")));
                    }
                    json!({"type": "cryptographic-asset", "bom-ref": bref, "name": a.name,
                           "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
                           "properties": props(unit, a, &extra)})
                }
                asset::PRIVKEY | asset::PUBKEY | files::PARAMS => {
                    let t = match a.kind.as_str() {
                        asset::PRIVKEY => "private-key",
                        asset::PUBKEY => "public-key",
                        _ => "other",
                    };
                    let mut rp = json!({"type": t});
                    if let Some(k) = algos.key(a) {
                        rp["algorithmRef"] = json!(k);
                    }
                    if let Some(b) = a.key_bits {
                        rp["size"] = json!(b);
                    }
                    if let Some(f) = &a.format {
                        rp["format"] = json!(f);
                    }
                    if let Some(e) = a.encrypted {
                        rp["secured"] = json!({"mechanism": if e { "passphrase" } else { "none" }});
                    }
                    let mut extra = vec![];
                    if let Some(m) = a.mode {
                        extra.push(("mode", format!("{m:04o}")));
                    }
                    json!({"type": "cryptographic-asset", "bom-ref": bref, "name": a.name,
                           "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rp},
                           "properties": props(unit, a, &extra)})
                }
                asset::TLS => {
                    let suites: Vec<Value> =
                        a.negotiated_cipher.iter().chain(a.weak_ciphers.iter()).map(|c| json!({"name": c})).collect();
                    let mut extra = vec![];
                    if let Some(g) = &a.negotiated_group {
                        extra.push(("group", g.clone()));
                    }
                    if !a.pq_groups.is_empty() {
                        extra.push(("pq_groups", a.pq_groups.join(",")));
                    }
                    if let Some(v) = &a.verify {
                        extra.push(("verify", v.clone()));
                    }
                    json!({"type": "cryptographic-asset", "bom-ref": bref, "name": a.name,
                           "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                               "type": "tls", "version": a.protocols.join(","), "cipherSuites": suites}},
                           "properties": props(unit, a, &extra)})
                }
                asset::LIB => json!({"type": "library", "bom-ref": bref, "name": a.name,
                                      "version": a.version.clone().unwrap_or_default(),
                                      "properties": props(unit, a, &[("family", a.family.clone().unwrap_or_default())])}),
                asset::CONF => json!({"type": "file", "bom-ref": bref, "name": a.name,
                                       "properties": props(unit, a, &[("value", a.value.clone().unwrap_or_default())])}),
                _ => json!({"type": "file", "bom-ref": bref, "name": a.name,
                            "properties": props(unit, a, &[("format", a.format.clone().unwrap_or_default())])}),
            };
            comps.push(c);
        }
    }
    comps.extend(algos.0.into_values());
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": iso(now),
            "tools": {"components": [{"type": "application", "name": "cbomops", "version": env!("CARGO_PKG_VERSION")}]},
            "component": {"type": "device", "bom-ref": "host", "name": host},
        },
        "components": comps,
    })
}
