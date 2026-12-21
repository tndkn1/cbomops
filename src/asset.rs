//! 暗号資産 (CBOM の 1 要素)。スキャンの結果は単位ごとに Vec<Asset> として保存し、
//! 毎日の評価 (rules) と CycloneDX CBOM の出力 (cbom) はこれを読む。

use serde::{Deserialize, Serialize};

pub const CERT: &str = "certificate";
pub const PRIVKEY: &str = "private-key";
pub const PUBKEY: &str = "public-key";
pub const TLS: &str = "tls-endpoint";
pub const LIB: &str = "library";
pub const CONF: &str = "config";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Asset {
    /// certificate | private-key | public-key | tls-endpoint | library | config
    pub kind: String,
    /// 単位の中で一意な参照 (証明書は指紋@場所、鍵はパス、TLS は host:port ...)
    pub id: String,
    /// 表示名 (証明書の CN、鍵のファイル名、パッケージ名、設定の項目名)
    pub name: String,
    /// ファイルのパス (設定は パス:行)、または tls://host:port
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,

    // ---- 鍵 (証明書の公開鍵を含む)
    /// RSA / EC / DSA / Ed25519 / ML-DSA-65 ...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<bool>,
    /// ファイルのパーミッション (秘密鍵)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,

    // ---- 証明書
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_ca: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub self_signed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub san: Vec<String>,
    /// 同じファイル (TLS では同じ接続) にある証明書の枚数
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_size: Option<usize>,
    /// チェーンの中の位置 (0 = サーバー証明書)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_index: Option<usize>,

    // ---- TLS エンドポイント
    /// 応じたプロトコル (SSLv3 / TLSv1 / TLSv1.1 / TLSv1.2 / TLSv1.3)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    /// 既定の接続で決まったもの
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_group: Option<String>,
    /// 受け入れた弱い暗号スイート
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub weak_ciphers: Vec<String>,
    /// 受け入れた耐量子 (ハイブリッド) 鍵交換のグループ
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pq_groups: Vec<String>,
    /// 検証結果 (ok か、失敗の理由)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<String>,
    /// ローカルの openssl では確かめられなかったこと
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub untested: Vec<String>,

    // ---- ライブラリ
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// openssl / openssh / gnutls / ...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,

    // ---- 設定
    /// sshd / nginx / apache / crypto-policies / openssl
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,

    /// 読めなかった・解析できなかった理由
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 量子計算機に対する安全性
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Quantum {
    Vulnerable,
    Safe,
    Unknown,
}

pub fn quantum(alg: &str) -> Quantum {
    let a = alg.to_ascii_uppercase();
    if a.starts_with("ML-DSA")
        || a.starts_with("ML-KEM")
        || a.starts_with("SLH-DSA")
        || a.starts_with("FN-DSA")
        || a.starts_with("XMSS")
        || a.starts_with("LMS")
    {
        Quantum::Safe
    } else if ["RSA", "DSA", "EC", "ECDSA", "ED25519", "ED448", "X25519", "X448", "DH"].contains(&a.as_str()) {
        Quantum::Vulnerable
    } else {
        Quantum::Unknown
    }
}

/// TLS の鍵交換グループが耐量子 (ハイブリッドを含む) か
pub fn pq_group(g: &str) -> bool {
    let u = g.to_ascii_uppercase();
    u.contains("MLKEM") || u.contains("ML-KEM") || u.contains("KYBER")
}

/// SSH の鍵交換が耐量子 (ハイブリッド) か
pub fn pq_ssh_kex(k: &str) -> bool {
    k.starts_with("mlkem") || k.starts_with("sntrup")
}

impl Asset {
    pub fn days_left(&self, now: i64) -> Option<i64> {
        self.not_after.map(|t| (t - now).div_euclid(86400))
    }

    /// 通知などに出す短い説明 (鍵の種類と長さ)
    pub fn key_desc(&self) -> String {
        let mut s = self.algorithm.clone().unwrap_or_else(|| "?".into());
        if let Some(c) = &self.curve {
            s += &format!(" {c}");
        } else if let Some(b) = self.key_bits {
            s += &format!(" {b}");
        }
        s
    }
}
