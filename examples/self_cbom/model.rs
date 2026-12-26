//! TLS の版・暗号スイート・鍵交換・署名は、rustls の既定の設定から読む (手書きの表にすると依存の更新でずれるため)。
//! rustls の外で使う暗号 (sha2・hmac・openssl コマンド) だけを手で補う。

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// 暗号を実装するクレートと役割。CBOM に載せる
const CRYPTO: &[(&str, &str)] = &[
    ("aws-lc-rs", "rustls が使う暗号の実装 (AWS-LC の Rust の窓口)"),
    ("aws-lc-sys", "AWS-LC 本体"),
    ("hmac", "anthropic クレートの Webhook の署名検証。cbomops からは呼ばない"),
    ("rustls", "TLS クライアント (Slack・ニュース・Claude API)"),
    ("rustls-webpki", "サーバー証明書の検証"),
    ("sha2", "資産の指紋 (SHA-256)"),
];

/// 名前は暗号に見えるが、暗号の処理を持たないと確かめたクレート (型・読み取り・証明書の置き場所・TLS のつなぎ)
const NOT_CRYPTO: &[&str] = &[
    "crypto-common",
    "digest",
    "hyper-rustls",
    "openssl-probe",
    "rustls-native-certs",
    "rustls-pki-types",
    "rustls-platform-verifier",
    "tokio-rustls",
    "webpki-roots",
    "x509-parser",
];

const SUSPECT: &[&str] = &[
    "aead",
    "aes",
    "argon",
    "bcrypt",
    "blake",
    "chacha",
    "cipher",
    "crypt",
    "curve25519",
    "digest",
    "dsa",
    "ecdh",
    "ed25519",
    "hkdf",
    "hmac",
    "kem",
    "lc-",
    "md-5",
    "md5",
    "openssl",
    "pbkdf",
    "poly1305",
    "ring",
    "rsa",
    "scrypt",
    "sha1",
    "sha2",
    "sha3",
    "tls",
    "webpki",
    "x509",
];

fn suspicious(name: &str) -> bool {
    // ring は string などに当たるので、完全に一致するときだけ見る
    SUSPECT.iter().any(|s| if *s == "ring" { name == "ring" } else { name.contains(s) })
}

/// `cargo tree --prefix none -f '{p}'` の出力 → 暗号のクレートの版。分類していないものがあれば失敗する
fn crypto_crates(tree: &str) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut unknown = BTreeSet::new();
    for l in tree.lines() {
        let mut w = l.split_whitespace();
        let (Some(name), Some(ver)) = (w.next(), w.next().and_then(|v| v.strip_prefix('v'))) else { continue };
        if CRYPTO.iter().any(|(n, _)| *n == name) {
            found.entry(name.into()).or_default().insert(ver.into());
        } else if suspicious(name) && !NOT_CRYPTO.contains(&name) {
            unknown.insert(name);
        }
    }
    if !unknown.is_empty() {
        bail!(
            "暗号かもしれない未分類の依存がある: {unknown:?}。examples/self_cbom/model.rs の CRYPTO か NOT_CRYPTO に足す"
        );
    }
    for (n, _) in CRYPTO {
        ensure!(found.contains_key(*n), "暗号のクレート {n} が依存にない。使わなくなったなら CRYPTO から外す");
    }
    Ok(found)
}

/// 方式の部品と、方式が中で使う別の方式 (HKDF → HMAC → ハッシュ、署名 → ハッシュ)
#[derive(Default)]
struct Algos(BTreeMap<String, Value>, BTreeMap<String, String>);

impl Algos {
    fn add(&mut self, name: &str, primitive: &str, extra: Value) -> String {
        let r = format!("crypto/algorithm/{name}");
        let mut p = json!({"primitive": primitive, "executionEnvironment": "software-plain-ram"});
        for (k, v) in extra.as_object().into_iter().flatten() {
            p[k] = v.clone();
        }
        self.0.entry(r.clone()).or_insert_with(|| {
            json!({"type": "cryptographic-asset", "bom-ref": r, "name": name,
                   "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": p}})
        });
        r
    }

    fn hash(&mut self, bits: &str) -> String {
        self.add(&format!("SHA-{bits}"), "hash", json!({"parameterSetIdentifier": bits}))
    }

    fn hmac(&mut self, bits: &str) -> String {
        let hash = self.hash(bits);
        let r = self.add(&format!("HMAC-SHA-{bits}"), "mac", json!({"parameterSetIdentifier": bits}));
        self.1.insert(r.clone(), hash);
        r
    }

    /// 暗号スイートの名前 → 共通鍵暗号・ハッシュ・鍵の導出。知らない形なら失敗する。
    /// 鍵の導出は TLS 1.3 が HKDF、1.2 が PRF で、どちらもスイートのハッシュの HMAC を使う
    fn suite(&mut self, version: &str, suite: &str) -> Result<Vec<String>> {
        let bulk = if suite.contains("AES_256_GCM") {
            self.add("AES-256-GCM", "ae", json!({"parameterSetIdentifier": "256", "mode": "gcm"}))
        } else if suite.contains("AES_128_GCM") {
            self.add("AES-128-GCM", "ae", json!({"parameterSetIdentifier": "128", "mode": "gcm"}))
        } else if suite.contains("CHACHA20_POLY1305") {
            self.add("ChaCha20-Poly1305", "ae", json!({"parameterSetIdentifier": "256"}))
        } else {
            bail!("知らない暗号スイート: {suite}");
        };
        let bits = match suite.rsplit('_').next() {
            Some("SHA256") => "256",
            Some("SHA384") => "384",
            _ => bail!("知らない暗号スイート: {suite}"),
        };
        let kdf = match version {
            "1.2" => "TLS12-PRF",
            "1.3" => "HKDF",
            _ => bail!("鍵の導出を決めていない TLS の版: {version}"),
        };
        let hash = self.hash(bits);
        let hmac = self.hmac(bits);
        let kdf = self.add(&format!("{kdf}-SHA-{bits}"), "kdf", json!({"parameterSetIdentifier": bits}));
        self.1.insert(kdf.clone(), hmac.clone());
        Ok(vec![bulk, hash, hmac, kdf])
    }

    fn kx(&mut self, group: &str) -> Result<String> {
        let (primitive, extra) = match group {
            "X25519" | "secp256r1" | "secp384r1" | "secp521r1" => {
                ("key-agree", json!({"curve": group, "nistQuantumSecurityLevel": 0}))
            }
            g if g.to_ascii_uppercase().contains("MLKEM") => {
                let bits = if g.ends_with("1024") { "1024" } else { "768" };
                let hybrid = !g.to_ascii_uppercase().starts_with("MLKEM");
                (if hybrid { "combiner" } else { "kem" }, json!({"parameterSetIdentifier": bits}))
            }
            _ => bail!("知らない鍵交換: {group}"),
        };
        Ok(self.add(group, primitive, extra))
    }

    fn sig(&mut self, scheme: &str) -> Result<String> {
        let extra = if scheme.starts_with("ML_DSA") {
            json!({"parameterSetIdentifier": scheme.rsplit('_').next()})
        } else if ["ECDSA", "ED25519", "RSA"].iter().any(|p| scheme.starts_with(p)) {
            json!({"nistQuantumSecurityLevel": 0})
        } else {
            bail!("知らない署名方式: {scheme}");
        };
        // ML-DSA は決まったハッシュを外から組み合わせない (中の SHAKE は載せない。ADR 0015)
        let bits = match scheme.rsplit('_').next() {
            _ if scheme.starts_with("ML_DSA") => None,
            Some("SHA256") => Some("256"),
            Some("SHA384") => Some("384"),
            Some("SHA512" | "ED25519") => Some("512"),
            _ => bail!("署名方式のハッシュが分からない: {scheme}"),
        };
        let r = self.add(scheme, "signature", extra);
        if let Some(bits) = bits {
            let hash = self.hash(bits);
            self.1.insert(r.clone(), hash);
        }
        Ok(r)
    }
}

pub fn build(tree: &str) -> Result<Value> {
    let crates = crypto_crates(tree)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut algos = Algos::default();

    let mut kx = vec![];
    for g in &provider.kx_groups {
        kx.push((g, algos.kx(&format!("{:?}", g.name()))?));
    }
    let mut sigs = vec![];
    for (s, _) in provider.signature_verification_algorithms.mapping {
        sigs.push(algos.sig(&format!("{s:?}"))?);
    }

    let mut protocols = vec![];
    for v in rustls::ALL_VERSIONS {
        let version = match v.version {
            rustls::ProtocolVersion::TLSv1_2 => "1.2",
            rustls::ProtocolVersion::TLSv1_3 => "1.3",
            other => bail!("知らない TLS の版: {other:?}"),
        };
        let mut suites = vec![];
        for s in provider.cipher_suites.iter().filter(|s| s.version().version == v.version) {
            let name = format!("{:?}", s.suite()).replacen("TLS13_", "TLS_", 1);
            suites.push(json!({"name": name, "algorithms": algos.suite(version, &name)?}));
        }
        ensure!(!suites.is_empty(), "TLS {version} の暗号スイートがない");
        // ML-DSA の署名は TLS 1.3 だけで使える
        let refs: Vec<&String> = kx
            .iter()
            .filter(|(g, _)| g.usable_for_version(v.version))
            .map(|(_, r)| r)
            .chain(sigs.iter().filter(|r| version == "1.3" || !r.contains("ML_DSA")))
            .collect();
        protocols.push(json!({
            "type": "cryptographic-asset", "bom-ref": format!("crypto/protocol/tls-{version}"),
            "name": format!("TLS {version} (クライアント)"),
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                "type": "tls", "version": version, "cipherSuites": suites, "cryptoRefArray": refs}},
        }));
    }
    let sha256 = algos.hash("256");
    let hmac = algos.hmac("256");

    let mut comps = vec![];
    let mut deps = vec![];
    let mut libs = vec![];
    let all: Vec<String> = algos.0.keys().cloned().collect();
    let tls: Vec<Value> = protocols.iter().map(|p| p["bom-ref"].clone()).collect();
    for (name, role) in CRYPTO {
        for ver in &crates[*name] {
            let purl = format!("pkg:cargo/{name}@{ver}");
            comps.push(json!({"type": "library", "bom-ref": purl, "name": name, "version": ver, "purl": purl,
                              "description": role}));
            let provides = match *name {
                "rustls" => json!(tls),
                "aws-lc-rs" | "aws-lc-sys" => json!(all),
                "rustls-webpki" => json!(sigs),
                "sha2" => json!([sha256]),
                "hmac" => json!([hmac]),
                _ => bail!("{name} が実装する暗号を決めていない"),
            };
            deps.push(json!({"ref": purl, "provides": provides}));
            libs.push(purl);
        }
    }
    // TLS の調査は外部のコマンドで行う。版も使える暗号も実行先のもので決まるので、方式は並べない
    comps.push(json!({
        "type": "application", "bom-ref": "external/openssl", "name": "openssl", "scope": "optional",
        "description": "TLS の調査で呼ぶ外部のコマンド (s_client)。版と方式は実行先による。\
                        調査のため、接続先に古い版や弱い暗号も試す",
    }));
    libs.push("external/openssl".into());
    deps.push(json!({"ref": "cbomops", "dependsOn": libs}));
    deps.extend(algos.1.iter().map(|(r, on)| json!({"ref": r, "dependsOn": [on]})));
    comps.extend(protocols);
    comps.extend(algos.0.into_values());

    Ok(json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "component": {"type": "application", "bom-ref": "cbomops", "name": env!("CARGO_PKG_NAME"),
                          "version": env!("CARGO_PKG_VERSION"),
                          "purl": concat!("pkg:cargo/cbomops@", env!("CARGO_PKG_VERSION"))},
        },
        "components": comps,
        "dependencies": deps,
    }))
}
