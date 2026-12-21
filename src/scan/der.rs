//! 鍵の種類と長さを知るための最小限の DER 読み取り。
//! 秘密鍵は種類・長さ・曲線だけを読み、鍵の値はどこにも残さない。

pub const SEQ: u8 = 0x30;
pub const INT: u8 = 0x02;
pub const BITSTR: u8 = 0x03;
pub const OCTSTR: u8 = 0x04;
pub const OID: u8 = 0x06;

/// (tag, 中身, 残り)
pub fn read(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > b.len() {
        return None;
    }
    Some((tag, &b[hdr..end], &b[end..]))
}

/// tag が一致するときだけ読む
pub fn expect(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (t, body, rest) = read(b)?;
    (t == tag).then_some((body, rest))
}

pub fn oid_string(b: &[u8]) -> String {
    let mut parts: Vec<u64> = vec![];
    let mut v = 0u64;
    for (i, &x) in b.iter().enumerate() {
        v = (v << 7) | (x & 0x7f) as u64;
        if x & 0x80 == 0 {
            if parts.is_empty() && i < b.len() {
                let (a, c) = if v < 40 {
                    (0, v)
                } else if v < 80 {
                    (1, v - 40)
                } else {
                    (2, v - 80)
                };
                parts.push(a);
                parts.push(c);
            } else {
                parts.push(v);
            }
            v = 0;
        }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}

/// 整数のビット長 (先頭の 0 を除く)
pub fn int_bits(b: &[u8]) -> u32 {
    let b = match b.iter().position(|&x| x != 0) {
        Some(i) => &b[i..],
        None => return 0,
    };
    (b.len() as u32 - 1) * 8 + (8 - b[0].leading_zeros())
}

/// 鍵の情報 (アルゴリズム・長さ・曲線)
#[derive(Debug, Default, Clone, PartialEq)]
pub struct KeyInfo {
    pub algorithm: String,
    pub bits: Option<u32>,
    pub curve: Option<String>,
}

/// 鍵のアルゴリズム OID → 名前 (固定長のものは長さも)
pub fn key_alg(oid: &str) -> (String, Option<u32>) {
    let (n, b) = match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => ("RSA", None),
        "1.2.840.10045.2.1" => ("EC", None),
        "1.2.840.10040.4.1" => ("DSA", None),
        "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => ("DH", None),
        "1.3.101.110" => ("X25519", Some(253)),
        "1.3.101.111" => ("X448", Some(448)),
        "1.3.101.112" => ("Ed25519", Some(256)),
        "1.3.101.113" => ("Ed448", Some(456)),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", None),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", None),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", None),
        "2.16.840.1.101.3.4.4.1" => ("ML-KEM-512", None),
        "2.16.840.1.101.3.4.4.2" => ("ML-KEM-768", None),
        "2.16.840.1.101.3.4.4.3" => ("ML-KEM-1024", None),
        "1.2.643.7.1.1.1.1" | "1.2.643.7.1.1.1.2" => ("GOST", None),
        "1.2.156.10197.1.301" => ("SM2", Some(256)),
        o if o.starts_with("2.16.840.1.101.3.4.3.") => {
            // 20〜31 は SLH-DSA (SPHINCS+)
            match o.rsplit('.').next().and_then(|x| x.parse::<u32>().ok()) {
                Some(20..=31) => ("SLH-DSA", None),
                _ => return (format!("OID {o}"), None),
            }
        }
        o => return (format!("OID {o}"), None),
    };
    (n.to_string(), b)
}

pub fn curve(oid: &str) -> (String, Option<u32>) {
    let (n, b) = match oid {
        "1.2.840.10045.3.1.7" => ("P-256", 256),
        "1.3.132.0.34" => ("P-384", 384),
        "1.3.132.0.35" => ("P-521", 521),
        "1.3.132.0.33" => ("P-224", 224),
        "1.2.840.10045.3.1.1" => ("P-192", 192),
        "1.3.132.0.10" => ("secp256k1", 256),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpoolP256r1", 256),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpoolP384r1", 384),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpoolP512r1", 512),
        "1.2.156.10197.1.301" => ("SM2", 256),
        o => return (format!("OID {o}"), None),
    };
    (n.to_string(), Some(b))
}

pub fn ssh_curve(name: &str) -> (String, Option<u32>) {
    match name {
        "nistp256" => ("P-256".into(), Some(256)),
        "nistp384" => ("P-384".into(), Some(384)),
        "nistp521" => ("P-521".into(), Some(521)),
        o => (o.into(), None),
    }
}

/// 署名アルゴリズム OID → 名前
pub fn sig_alg(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.14" => "sha224WithRSAEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.1" => "ecdsa-with-SHA224",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10040.4.3" => "dsa-with-SHA1",
        "2.16.840.1.101.3.4.3.1" => "dsa-with-SHA224",
        "2.16.840.1.101.3.4.3.2" => "dsa-with-SHA256",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        o => {
            let (n, _) = key_alg(o);
            return n;
        }
    }
    .to_string()
}

/// 署名に使うハッシュが弱いか (md2 / md5 / sha1)
pub fn weak_sig_hash(sig: &str) -> Option<&'static str> {
    let s = sig.to_ascii_lowercase();
    if s.starts_with("md2") {
        Some("MD2")
    } else if s.starts_with("md5") {
        Some("MD5")
    } else if s.starts_with("sha1") || s.ends_with("sha1") {
        Some("SHA-1")
    } else {
        None
    }
}

/// AlgorithmIdentifier の中身 (SEQ の body) → (OID, params の生 DER)
fn alg_id(body: &[u8]) -> Option<(String, &[u8])> {
    let (oid, params) = expect(body, OID)?;
    Some((oid_string(oid), params))
}

/// アルゴリズム OID と params、鍵の値から長さ・曲線を決める
fn info_from(oid: &str, params: &[u8], key: Option<&[u8]>, private: bool) -> KeyInfo {
    let (alg, mut bits) = key_alg(oid);
    let mut curve_name = None;
    match alg.as_str() {
        "RSA" => {
            if let Some(k) = key {
                bits = if private { rsa_private_bits(k) } else { rsa_public_bits(k) };
            }
        }
        "EC" => {
            if let Some((o, _)) = expect(params, OID) {
                let (c, b) = curve(&oid_string(o));
                curve_name = Some(c);
                bits = b;
            }
        }
        "DSA" | "DH" => {
            if let Some((seq, _)) = expect(params, SEQ)
                && let Some((p, _)) = expect(seq, INT)
            {
                bits = Some(int_bits(p));
            }
        }
        _ => {}
    }
    KeyInfo { algorithm: alg, bits, curve: curve_name }
}

/// SubjectPublicKeyInfo (DER 全体)
pub fn spki(der: &[u8]) -> Option<KeyInfo> {
    let (body, _) = expect(der, SEQ)?;
    let (alg, rest) = expect(body, SEQ)?;
    let (bits, _) = expect(rest, BITSTR)?;
    let (oid, params) = alg_id(alg)?;
    Some(info_from(&oid, params, bits.get(1..), false))
}

/// RSAPublicKey (SEQ{n, e})
fn rsa_public_bits(b: &[u8]) -> Option<u32> {
    let (seq, _) = expect(b, SEQ)?;
    let (n, _) = expect(seq, INT)?;
    Some(int_bits(n))
}

/// RSAPrivateKey (SEQ{version, n, ...})
fn rsa_private_bits(b: &[u8]) -> Option<u32> {
    let (seq, _) = expect(b, SEQ)?;
    let (_, rest) = expect(seq, INT)?;
    let (n, _) = expect(rest, INT)?;
    Some(int_bits(n))
}

/// PKCS#8 PrivateKeyInfo / OneAsymmetricKey
pub fn pkcs8(der: &[u8]) -> Option<KeyInfo> {
    let (body, _) = expect(der, SEQ)?;
    let (_, rest) = expect(body, INT)?;
    let (alg, rest) = expect(rest, SEQ)?;
    let (key, _) = expect(rest, OCTSTR)?;
    let (oid, params) = alg_id(alg)?;
    Some(info_from(&oid, params, Some(key), true))
}

/// PKCS#1 RSAPrivateKey ("RSA PRIVATE KEY")
pub fn pkcs1_rsa(der: &[u8]) -> Option<KeyInfo> {
    Some(KeyInfo { algorithm: "RSA".into(), bits: rsa_private_bits(der), curve: None })
}

/// PKCS#1 RSAPublicKey ("RSA PUBLIC KEY")
pub fn pkcs1_rsa_pub(der: &[u8]) -> Option<KeyInfo> {
    Some(KeyInfo { algorithm: "RSA".into(), bits: rsa_public_bits(der), curve: None })
}

/// SEC1 ECPrivateKey ("EC PRIVATE KEY"): SEQ{version, privateKey, [0] params, [1] publicKey}
pub fn sec1_ec(der: &[u8]) -> Option<KeyInfo> {
    let (body, _) = expect(der, SEQ)?;
    let (_, rest) = expect(body, INT)?;
    let (_, mut rest) = expect(rest, OCTSTR)?;
    let mut info = KeyInfo { algorithm: "EC".into(), ..Default::default() };
    while let Some((tag, inner, r)) = read(rest) {
        if tag == 0xa0
            && let Some((o, _)) = expect(inner, OID)
        {
            let (c, b) = curve(&oid_string(o));
            info.curve = Some(c);
            info.bits = b;
        }
        rest = r;
    }
    Some(info)
}

/// "DSA PRIVATE KEY": SEQ{version, p, q, g, y, x}
pub fn dsa_private(der: &[u8]) -> Option<KeyInfo> {
    let (body, _) = expect(der, SEQ)?;
    let (_, rest) = expect(body, INT)?;
    let (p, _) = expect(rest, INT)?;
    Some(KeyInfo { algorithm: "DSA".into(), bits: Some(int_bits(p)), curve: None })
}

// ------------------------------------------------------------------ OpenSSH
fn ssh_string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let s = b.get(4..4 + n)?;
    Some((s, &b[4 + n..]))
}

/// SSH の公開鍵ブロブ (type, ...)
pub fn ssh_pub_blob(b: &[u8]) -> Option<KeyInfo> {
    let (t, rest) = ssh_string(b)?;
    let t = std::str::from_utf8(t).ok()?;
    let base = t.trim_start_matches("sk-").split('@').next().unwrap_or(t);
    Some(match base {
        "ssh-rsa" => {
            let (_, rest) = ssh_string(rest)?; // e
            let (n, _) = ssh_string(rest)?;
            KeyInfo { algorithm: "RSA".into(), bits: Some(int_bits(n)), curve: None }
        }
        "ssh-dss" => {
            let (p, _) = ssh_string(rest)?;
            KeyInfo { algorithm: "DSA".into(), bits: Some(int_bits(p)), curve: None }
        }
        "ssh-ed25519" => KeyInfo { algorithm: "Ed25519".into(), bits: Some(256), curve: None },
        "ssh-ed448" => KeyInfo { algorithm: "Ed448".into(), bits: Some(456), curve: None },
        b if b.starts_with("ecdsa-sha2-") => {
            let (c, bits) = ssh_curve(b.trim_start_matches("ecdsa-sha2-"));
            KeyInfo { algorithm: "EC".into(), bits, curve: Some(c) }
        }
        other => KeyInfo { algorithm: other.into(), bits: None, curve: None },
    })
}

/// "OPENSSH PRIVATE KEY" の中身 → (鍵, 暗号化されているか)。公開鍵の部分だけを読む
pub fn openssh_private(b: &[u8]) -> Option<(KeyInfo, bool)> {
    let rest = b.strip_prefix(b"openssh-key-v1\0")?;
    let (cipher, rest) = ssh_string(rest)?;
    let (_, rest) = ssh_string(rest)?; // kdfname
    let (_, rest) = ssh_string(rest)?; // kdfoptions
    let n = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?);
    if n == 0 {
        return None;
    }
    let (blob, _) = ssh_string(&rest[4..])?;
    Some((ssh_pub_blob(blob)?, cipher != b"none"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid() {
        assert_eq!(oid_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), "1.2.840.113549.1.1.1");
        assert_eq!(oid_string(&[0x2b, 0x65, 0x70]), "1.3.101.112");
        assert_eq!(oid_string(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]), "2.16.840.1.101.3.4.3.18");
    }

    #[test]
    fn bits() {
        assert_eq!(int_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(int_bits(&[0x01]), 1);
        assert_eq!(int_bits(&[0x00]), 0);
    }

    #[test]
    fn algs() {
        assert_eq!(key_alg("2.16.840.1.101.3.4.3.21").0, "SLH-DSA");
        assert_eq!(sig_alg("1.2.840.113549.1.1.5"), "sha1WithRSAEncryption");
        assert_eq!(weak_sig_hash("ecdsa-with-SHA1"), Some("SHA-1"));
        assert_eq!(weak_sig_hash("sha256WithRSAEncryption"), None);
        assert_eq!(weak_sig_hash("ML-DSA-65"), None);
    }
}
