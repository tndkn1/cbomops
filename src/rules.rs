//! 暗号資産 → 検出。毎日の評価で全単位の最新の資産に当てる (証明書の残り日数は日々変わるため)。
//!
//! 分類 (category):
//!   expiry  証明書の期限
//!   weak    弱い・廃止された暗号、危険な設定、鍵の扱い
//!   pqc     耐量子暗号への移行の対象 (量子計算機で破られる鍵交換・署名、PQC 非対応のライブラリ)

use crate::asset::{self, Asset, Quantum, quantum};
use crate::config::{Rules, sev_rank};
use crate::scan::{der, files, libs};
use crate::util::{fnmatch, local_date};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    /// unit|rule|asset_id
    pub key: String,
    pub unit: String,
    pub rule: String,
    pub category: String,
    pub severity: String,
    pub asset_kind: String,
    pub asset_id: String,
    pub asset_name: String,
    pub location: String,
    /// 何が問題か (1 行)
    pub detail: String,
    /// どうすればよいか (1 行)
    pub fix: String,
    /// 証明書の期限 (日付)
    pub expires: Option<String>,
    pub days_left: Option<i64>,
}

struct Ev<'a> {
    unit: &'a str,
    rules: &'a Rules,
    out: Vec<Finding>,
}

impl Ev<'_> {
    fn add(&mut self, a: &Asset, rule: &str, cat: &str, sev: &str, detail: String, fix: &str) {
        if self.rules.disable.iter().any(|d| fnmatch(rule, d)) {
            return;
        }
        self.out.push(Finding {
            key: format!("{}|{rule}|{}", self.unit, a.id),
            unit: self.unit.into(),
            rule: rule.into(),
            category: cat.into(),
            severity: sev.into(),
            asset_kind: a.kind.clone(),
            asset_id: a.id.clone(),
            asset_name: a.name.clone(),
            location: a.location.clone(),
            detail,
            fix: fix.into(),
            expires: a.not_after.map(local_date),
            days_left: None,
        });
    }
}

pub fn evaluate(unit: &str, assets: &[Asset], rules: &Rules, now: i64) -> Vec<Finding> {
    let mut ev = Ev { unit, rules, out: vec![] };
    for a in assets {
        if a.error.is_some() && a.algorithm.is_none() && a.kind != asset::TLS {
            continue;
        }
        match a.kind.as_str() {
            asset::CERT => cert(&mut ev, a, now),
            asset::PRIVKEY | asset::PUBKEY | files::PARAMS => key(&mut ev, a),
            asset::TLS => tls(&mut ev, a),
            asset::LIB => lib(&mut ev, a),
            asset::CONF => conf(&mut ev, a),
            _ => {}
        }
    }
    ev.out
}

// ------------------------------------------------------------------ 鍵の強さ (証明書・鍵で共通)
/// (重大度, 説明) 弱くなければ None
fn weak_key(a: &Asset, r: &Rules) -> Option<(&'static str, String)> {
    let alg = a.algorithm.as_deref()?;
    let bits = a.key_bits;
    match alg {
        "RSA" | "DH" => {
            let b = bits?;
            (b < r.min_rsa_bits).then(|| (if b < 1024 { "CRITICAL" } else { "HIGH" }, format!("{alg} {b} bit")))
        }
        "DSA" => Some((
            if bits.unwrap_or(0) < 1024 { "HIGH" } else { "MEDIUM" },
            format!("DSA{} (廃止)", bits.map(|b| format!(" {b} bit")).unwrap_or_default()),
        )),
        "EC" => {
            let b = bits?;
            (b < r.min_ec_bits).then(|| ("HIGH", format!("EC {} ({b} bit)", a.curve.as_deref().unwrap_or("?"))))
        }
        _ => None,
    }
}

fn pqc_sig(ev: &mut Ev, a: &Asset, what: &str) {
    if let Some(alg) = a.algorithm.as_deref()
        && quantum(alg) == Quantum::Vulnerable
    {
        ev.add(
            a,
            "PQC-VULNERABLE-KEY",
            "pqc",
            "LOW",
            format!("{what}の鍵が量子計算機で破られる方式 ({})", a.key_desc()),
            "ML-DSA / ML-KEM (またはハイブリッド) への移行を計画する",
        );
    }
}

fn cert(ev: &mut Ev, a: &Asset, now: i64) {
    let r = ev.rules;
    if let Some(na) = a.not_after {
        let days = (na - now).div_euclid(86400);
        if na <= now {
            ev.add(
                a,
                "CERT-EXPIRED",
                "expiry",
                "CRITICAL",
                format!("期限切れ ({}、{} 日前)", local_date(na), -days),
                "証明書を更新して、使っているサービスを再読み込みする。不要ならファイルを消す",
            );
        } else if days < r.cert_expiry.low_days {
            let e = &r.cert_expiry;
            let sev = if days < e.high_days {
                "HIGH"
            } else if days < e.medium_days {
                "MEDIUM"
            } else {
                "LOW"
            };
            ev.add(
                a,
                "CERT-EXPIRING",
                "expiry",
                sev,
                format!("残り {days} 日 ({} まで)", local_date(na)),
                "更新する (自動更新なら certbot renew --dry-run などで動作を確かめる)",
            );
        }
        if let Some(f) = ev.out.last_mut()
            && f.asset_id == a.id
            && f.category == "expiry"
        {
            f.days_left = Some(days);
        }
    }
    if a.not_before.is_some_and(|t| t > now) {
        ev.add(
            a,
            "CERT-NOT-YET-VALID",
            "expiry",
            "LOW",
            format!("まだ有効でない ({} から)", local_date(a.not_before.unwrap())),
            "時計のずれか、発行日時の誤りを確かめる",
        );
    }
    // 自己署名の証明書の署名は検証に使われない (証明書そのものを信頼する) ので LOW にする
    if let Some(sig) = a.signature_algorithm.as_deref()
        && let Some(h) = der::weak_sig_hash(sig)
    {
        ev.add(
            a,
            "CERT-WEAK-SIGNATURE",
            "weak",
            if a.self_signed { "LOW" } else { "HIGH" },
            format!("署名のハッシュが {h} ({sig}{})", if a.self_signed { "、自己署名" } else { "" }),
            "SHA-256 以上で署名した証明書を発行し直す",
        );
    }
    if let Some((sev, d)) = weak_key(a, r) {
        ev.add(
            a,
            "CERT-WEAK-KEY",
            "weak",
            sev,
            format!("公開鍵が弱い: {d}"),
            "RSA 3072 / ECDSA P-256 以上の鍵で発行し直す",
        );
    }
    pqc_sig(ev, a, if a.is_ca { "CA 証明書" } else { "証明書" });
}

fn key(ev: &mut Ev, a: &Asset) {
    let r = ev.rules;
    let what = match a.kind.as_str() {
        asset::PRIVKEY => "秘密鍵",
        asset::PUBKEY => "公開鍵",
        _ => "DH パラメータ",
    };
    if let Some((sev, d)) = weak_key(a, r) {
        let (rule, fix) = if a.kind == files::PARAMS {
            ("DH-WEAK-PARAMS", "openssl dhparam 2048 以上で作り直す (または ECDHE のみにして DH を使わない)")
        } else {
            ("KEY-WEAK", "RSA 3072 / Ed25519 / ECDSA P-256 以上の鍵に置き換える")
        };
        ev.add(a, rule, "weak", sev, format!("{what}が弱い: {d}"), fix);
    }
    if a.kind == asset::PRIVKEY
        && r.key_world_readable
        && let Some(m) = a.mode
        && m & 0o004 != 0
    {
        let enc = a.encrypted == Some(true);
        ev.add(
            a,
            "KEY-WORLD-READABLE",
            "weak",
            if enc { "LOW" } else { "HIGH" },
            format!("秘密鍵を誰でも読める (mode {m:04o}{})", if enc { "、暗号化済み" } else { "" }),
            "chmod 600 (サービスのグループで読むなら 640) にする",
        );
    }
    if a.kind != files::PARAMS {
        pqc_sig(ev, a, what);
    }
}

// ------------------------------------------------------------------ TLS
const WEAK_HIGH: &[&str] = &["RC4", "NULL", "EXP", "ADH", "AECDH", "MD5", "RC2"];
const WEAK_MED: &[&str] = &["3DES", "DES-CBC3", "IDEA", "SEED"];

fn cipher_sev(c: &str) -> &'static str {
    let u = c.to_ascii_uppercase();
    if WEAK_HIGH.iter().any(|w| u.contains(w)) || (u.contains("DES") && !u.contains("3DES") && !u.contains("CBC3")) {
        "HIGH"
    } else if WEAK_MED.iter().any(|w| u.contains(w)) {
        "MEDIUM"
    } else {
        "LOW"
    }
}

fn tls(ev: &mut Ev, a: &Asset) {
    if a.error.is_some() {
        return;
    }
    let old: Vec<&str> =
        a.protocols.iter().map(String::as_str).filter(|p| ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"].contains(p)).collect();
    if !old.is_empty() {
        let sev = if old.iter().any(|p| p.starts_with("SSL")) { "CRITICAL" } else { "HIGH" };
        ev.add(
            a,
            "TLS-OLD-PROTOCOL",
            "weak",
            sev,
            format!("古いプロトコルに応じる: {}", old.join(", ")),
            "TLS 1.2 以上だけにする (nginx: ssl_protocols TLSv1.2 TLSv1.3;)",
        );
    }
    if !a.weak_ciphers.is_empty() {
        let sev = a.weak_ciphers.iter().map(|c| cipher_sev(c)).min_by_key(|s| sev_rank(s)).unwrap_or("MEDIUM");
        ev.add(
            a,
            "TLS-WEAK-CIPHER",
            "weak",
            sev,
            format!("弱い暗号スイートに応じる: {}", a.weak_ciphers.join(", ")),
            "AEAD (AES-GCM / ChaCha20-Poly1305) と ECDHE だけにする",
        );
    }
    let has13 = a.protocols.iter().any(|p| p == "TLSv1.3");
    if !has13 && !a.protocols.is_empty() {
        ev.add(
            a,
            "TLS-NO-TLS13",
            "weak",
            "LOW",
            "TLS 1.3 に応じない".into(),
            "TLS 1.3 を有効にする (OpenSSL 1.1.1 以上)",
        );
    }
    if ev.rules.tls_verify
        && let Some(v) = a.verify.as_deref()
    {
        // 期限切れ (10) は CERT-EXPIRED で出す
        if v != "ok" && !v.starts_with("10 ") {
            ev.add(
                a,
                "TLS-CERT-UNVERIFIED",
                "weak",
                "LOW",
                format!("証明書を検証できない: {v}"),
                "信頼できる CA の証明書と中間証明書を設定する (内部 CA なら受容リストへ)",
            );
        }
    }
    let pq_untested = a.untested.iter().any(|u| u.starts_with("耐量子"));
    if !pq_untested && a.pq_groups.is_empty() && !a.protocols.is_empty() {
        ev.add(
            a,
            "PQC-TLS-KEX",
            "pqc",
            "MEDIUM",
            format!(
                "耐量子の鍵交換に応じない ({}{})",
                if has13 { "鍵交換 " } else { "TLS 1.3 なし、" },
                a.negotiated_group.as_deref().unwrap_or("?")
            ),
            "OpenSSL 3.5 以上などで X25519MLKEM768 を有効にする (今の通信を後で解読される恐れ)",
        );
    }
}

// ------------------------------------------------------------------ ライブラリ
fn lib(ev: &mut Ev, a: &Asset) {
    let (Some(fam), Some(v)) = (a.family.as_deref(), a.version.as_deref()) else { return };
    let up = libs::upstream(v);
    match fam {
        "openssl" => {
            if libs::version_lt(&up, &[3, 0]) {
                ev.add(
                    a,
                    "LIB-EOL",
                    "weak",
                    "LOW",
                    format!("OpenSSL {up} は上流のサポートが終了"),
                    "ディストリの延長サポートの有無を確かめ、なければ OS を更新する",
                );
            }
            if libs::version_lt(&up, &[3, 5]) {
                ev.add(
                    a,
                    "PQC-LIB",
                    "pqc",
                    "LOW",
                    format!("OpenSSL {up} は ML-KEM / ML-DSA に非対応 (3.5 から)"),
                    "OpenSSL 3.5 以上を含む OS への更新を計画する",
                );
            }
        }
        "openssh" => {
            if libs::version_lt(&up, &[9, 0]) {
                ev.add(
                    a,
                    "PQC-LIB",
                    "pqc",
                    "MEDIUM",
                    format!("OpenSSH {up} は耐量子の鍵交換に非対応"),
                    "OpenSSH 9.0 以上 (sntrup761x25519)、できれば 9.9 以上 (mlkem768x25519) にする",
                );
            } else if libs::version_lt(&up, &[9, 9]) {
                ev.add(
                    a,
                    "PQC-LIB",
                    "pqc",
                    "INFO",
                    format!("OpenSSH {up} は mlkem768x25519 に非対応 (sntrup761x25519 は使える)"),
                    "OpenSSH 9.9 以上で mlkem768x25519-sha256 を使う",
                );
            }
        }
        _ => {}
    }
}

// ------------------------------------------------------------------ 設定
/// SSH のアルゴリズム → (重大度, 理由)
fn ssh_weak(directive: &str, alg: &str) -> Option<(&'static str, &'static str)> {
    let a = alg.to_ascii_lowercase();
    match directive {
        "Ciphers" => {
            if a.contains("arcfour")
                || a.contains("3des")
                || a.contains("blowfish")
                || a.contains("cast128")
                || a == "none"
            {
                Some(("HIGH", "廃止された暗号"))
            } else if a.ends_with("-cbc") || a.contains("rijndael") {
                Some(("MEDIUM", "CBC モード"))
            } else {
                None
            }
        }
        "MACs" => {
            if a.contains("md5") || a.contains("ripemd") || a.contains("-96") || a.starts_with("umac-64") {
                Some(("HIGH", "弱い MAC"))
            } else if a.starts_with("hmac-sha1") {
                Some(("MEDIUM", "SHA-1 の MAC"))
            } else {
                None
            }
        }
        "KexAlgorithms" => {
            if a.contains("group1-sha1") || a.contains("gss-gex-sha1") || a.contains("gss-group1") {
                Some(("HIGH", "1024 bit の DH"))
            } else if a.ends_with("sha1") || a.contains("sha1-") {
                Some(("MEDIUM", "SHA-1 の鍵交換"))
            } else {
                None
            }
        }
        _ => {
            if a.starts_with("ssh-dss") {
                Some(("HIGH", "DSA"))
            } else if a == "ssh-rsa" || a.starts_with("ssh-rsa-cert") {
                Some(("MEDIUM", "SHA-1 の RSA 署名"))
            } else {
                None
            }
        }
    }
}

/// sshd の値で有効になるアルゴリズム。'-' (外す) なら空、'+' / '^' は付け足したもの
fn ssh_enabled(v: &str) -> Vec<&str> {
    if v.starts_with('-') {
        return vec![];
    }
    v.trim_start_matches(['+', '^']).split(',').map(str::trim).filter(|s| !s.is_empty()).collect()
}

/// 暗号スイートの文字列で、明示的に有効にしている弱いもの
pub fn weak_cipher_tokens(s: &str) -> Vec<String> {
    let mut out = vec![];
    for t in s.split([':', ' ', ',']).map(str::trim).filter(|t| !t.is_empty()) {
        if t.starts_with('!') || t.starts_with('-') {
            continue;
        }
        let t2 = t.trim_start_matches('+');
        let u = t2.to_ascii_uppercase();
        if u.starts_with("@SECLEVEL=0") {
            out.push(t2.to_string());
            continue;
        }
        let weak =
            ["RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "EXP-", "MD5", "ANULL", "ENULL", "ADH", "IDEA", "SEED", "RC2"];
        if weak.iter().any(|w| u.contains(w)) || u == "DES" || u == "LOW" || u == "EXP" {
            out.push(t2.to_string());
        }
    }
    out
}

/// nginx / apache の有効なプロトコル
pub fn enabled_protocols(kind: &str, v: &str) -> Vec<String> {
    let all = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
    let canon = |t: &str| all.iter().find(|x| x.eq_ignore_ascii_case(t)).map(|s| s.to_string());
    if kind == "nginx" {
        return v.split_whitespace().filter_map(canon).collect();
    }
    // apache: "all -SSLv3 -TLSv1" / "+TLSv1.2 +TLSv1.3" / "TLSv1.2"
    let mut set: Vec<String> = vec![];
    for t in v.split_whitespace() {
        let (op, name) = match t.chars().next() {
            Some('+') => ('+', &t[1..]),
            Some('-') => ('-', &t[1..]),
            _ => ('=', t),
        };
        let names: Vec<String> = if name.eq_ignore_ascii_case("all") {
            all[1..].iter().map(|s| s.to_string()).collect()
        } else {
            canon(name).into_iter().collect()
        };
        match op {
            '-' => set.retain(|x| !names.contains(x)),
            '+' => set.extend(names),
            _ => {
                set.clear();
                set.extend(names)
            }
        }
    }
    set.dedup();
    set
}

fn conf(ev: &mut Ev, a: &Asset) {
    let (Some(kind), Some(d), Some(v)) = (a.config_kind.as_deref(), a.directive.as_deref(), a.value.as_deref()) else {
        return;
    };
    match (kind, d) {
        (
            "sshd",
            "Ciphers"
            | "MACs"
            | "KexAlgorithms"
            | "HostKeyAlgorithms"
            | "PubkeyAcceptedAlgorithms"
            | "CASignatureAlgorithms",
        ) => {
            let en = ssh_enabled(v);
            let weak: Vec<(&str, &str, &str)> =
                en.iter().filter_map(|x| ssh_weak(d, x).map(|(s, why)| (*x, s, why))).collect();
            if !weak.is_empty() {
                let sev = weak.iter().map(|w| w.1).min_by_key(|s| sev_rank(s)).unwrap();
                let list: Vec<String> = weak.iter().map(|(x, _, why)| format!("{x} ({why})")).collect();
                ev.add(
                    a,
                    "SSH-WEAK-ALGORITHM",
                    "weak",
                    sev,
                    format!("{d} で弱い方式を有効にしている: {}", list.join(", ")),
                    "この項目から外す (既定値に任せるなら行ごと消す)",
                );
            }
            // KexAlgorithms を明示して、耐量子のものを含めていない ('+' は既定値に足すだけなので対象外)
            if d == "KexAlgorithms" && !v.starts_with('+') {
                let removed_pq = v.starts_with('-') && v[1..].split(',').any(|k| asset::pq_ssh_kex(k.trim()));
                let set_no_pq = !v.starts_with('-') && !en.iter().any(|k| asset::pq_ssh_kex(k));
                if removed_pq || set_no_pq {
                    ev.add(
                        a,
                        "PQC-SSH-KEX",
                        "pqc",
                        "MEDIUM",
                        "KexAlgorithms に耐量子の鍵交換がない".into(),
                        "先頭に mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com を足す",
                    );
                }
            }
        }
        ("sshd", "RequiredRSASize") if v.parse::<u32>().is_ok_and(|b| b < 2048) => {
            ev.add(a, "SSH-WEAK-ALGORITHM", "weak", "MEDIUM", format!("RequiredRSASize {v}"), "2048 以上にする");
        }
        ("nginx", "ssl_protocols") | ("apache", "SSLProtocol") => {
            let en = enabled_protocols(kind, v);
            let old: Vec<&String> = en.iter().filter(|p| ["SSLv3", "TLSv1", "TLSv1.1"].contains(&p.as_str())).collect();
            if !old.is_empty() {
                let sev = if old.iter().any(|p| p.starts_with("SSL")) { "CRITICAL" } else { "HIGH" };
                ev.add(
                    a,
                    "CONF-OLD-PROTOCOL",
                    "weak",
                    sev,
                    format!(
                        "{d} で古いプロトコルを有効にしている: {}",
                        old.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                    "TLSv1.2 TLSv1.3 だけにする",
                );
            }
        }
        ("nginx", "ssl_ciphers") | ("apache", "SSLCipherSuite") | ("openssl", "CipherString") => {
            let w = weak_cipher_tokens(v);
            if !w.is_empty() {
                ev.add(
                    a,
                    "CONF-WEAK-CIPHER",
                    "weak",
                    "MEDIUM",
                    format!("{d} で弱い暗号を有効にしている: {}", w.join(", ")),
                    "!aNULL:!eNULL:!RC4:!3DES:!MD5 で外すか、Mozilla の intermediate 設定にする",
                );
            } else if v.to_ascii_uppercase().contains("@SECLEVEL=1") {
                ev.add(
                    a,
                    "CONF-WEAK-CIPHER",
                    "weak",
                    "LOW",
                    format!("{d} で @SECLEVEL=1"),
                    "@SECLEVEL=2 (既定) に戻す",
                );
            }
        }
        ("openssl", "MinProtocol") => {
            let u = v.trim();
            if ["SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"].iter().any(|x| x.eq_ignore_ascii_case(u)) {
                ev.add(
                    a,
                    "CONF-OLD-PROTOCOL",
                    "weak",
                    "MEDIUM",
                    format!("OpenSSL の既定で {u} を許している"),
                    "MinProtocol = TLSv1.2 にする",
                );
            }
        }
        ("crypto-policies", "policy") => {
            let base = v.split(':').next().unwrap_or(v);
            if base.eq_ignore_ascii_case("LEGACY") || v.to_ascii_uppercase().contains(":SHA1") {
                ev.add(
                    a,
                    "CRYPTO-POLICY-LEGACY",
                    "weak",
                    "MEDIUM",
                    format!("システム全体の暗号ポリシーが {v}"),
                    "update-crypto-policies --set DEFAULT (必要なら例外はサービス単位で)",
                );
            }
        }
        ("nginx", "ssl_ecdh_curve") | ("openssl", "Groups") => groups(ev, a, d, v),
        ("nginx", "ssl_conf_command") | ("apache", "SSLOpenSSLConfCmd") => {
            let mut it = v.split_whitespace();
            if it.next().is_some_and(|k| k.eq_ignore_ascii_case("Groups") || k.eq_ignore_ascii_case("Curves")) {
                groups(ev, a, d, &it.collect::<Vec<_>>().join(" "));
            }
        }
        _ => {}
    }
}

fn groups(ev: &mut Ev, a: &Asset, d: &str, v: &str) {
    if v.eq_ignore_ascii_case("auto") || v.trim().is_empty() || v.contains("DEFAULT") {
        return;
    }
    if !v.split([':', ',', ' ']).any(asset::pq_group) {
        ev.add(
            a,
            "PQC-CONF-GROUPS",
            "pqc",
            "MEDIUM",
            format!("{d} で鍵交換のグループを固定していて、耐量子のものがない ({v})"),
            "先頭に X25519MLKEM768 を足す (OpenSSL 3.5 以上)",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        Rules::default()
    }
    fn ids(f: &[Finding]) -> Vec<(&str, &str)> {
        f.iter().map(|x| (x.rule.as_str(), x.severity.as_str())).collect()
    }

    #[test]
    fn cert_expiry_levels() {
        let now = 1_800_000_000;
        let mk = |days: i64| Asset {
            kind: asset::CERT.into(),
            id: format!("c{days}"),
            algorithm: Some("Ed25519".into()),
            not_after: Some(now + days * 86400 + 10),
            signature_algorithm: Some("Ed25519".into()),
            ..Default::default()
        };
        let sev = |d: i64| {
            evaluate("u", &[mk(d)], &rules(), now)
                .into_iter()
                .find(|f| f.category == "expiry")
                .map(|f| (f.rule, f.severity, f.days_left))
        };
        assert_eq!(sev(90), None);
        assert_eq!(sev(45), Some(("CERT-EXPIRING".into(), "LOW".into(), Some(45))));
        assert_eq!(sev(20), Some(("CERT-EXPIRING".into(), "MEDIUM".into(), Some(20))));
        assert_eq!(sev(3), Some(("CERT-EXPIRING".into(), "HIGH".into(), Some(3))));
        assert_eq!(sev(-2).unwrap().0, "CERT-EXPIRED");
        assert_eq!(sev(-2).unwrap().1, "CRITICAL");
    }

    #[test]
    fn weak_cert() {
        let a = Asset {
            kind: asset::CERT.into(),
            id: "x".into(),
            algorithm: Some("RSA".into()),
            key_bits: Some(1024),
            signature_algorithm: Some("sha1WithRSAEncryption".into()),
            ..Default::default()
        };
        let f = evaluate("u", std::slice::from_ref(&a), &rules(), 0);
        assert_eq!(
            ids(&f),
            vec![("CERT-WEAK-SIGNATURE", "HIGH"), ("CERT-WEAK-KEY", "HIGH"), ("PQC-VULNERABLE-KEY", "LOW")]
        );
        assert_eq!(f[0].key, "u|CERT-WEAK-SIGNATURE|x");
        // 自己署名の証明書の署名は LOW
        let root = Asset { self_signed: true, is_ca: true, ..a };
        assert!(ids(&evaluate("u", &[root], &rules(), 0)).contains(&("CERT-WEAK-SIGNATURE", "LOW")));
        // 無効にした規則
        let mut r = rules();
        r.disable = vec!["PQC-*".into()];
        let f = evaluate(
            "u",
            &[Asset {
                kind: asset::PUBKEY.into(),
                algorithm: Some("EC".into()),
                key_bits: Some(256),
                ..Default::default()
            }],
            &r,
            0,
        );
        assert!(f.is_empty());
    }

    #[test]
    fn key_perms() {
        let a = Asset {
            kind: asset::PRIVKEY.into(),
            algorithm: Some("Ed25519".into()),
            key_bits: Some(256),
            mode: Some(0o644),
            encrypted: Some(false),
            ..Default::default()
        };
        assert_eq!(
            ids(&evaluate("u", &[a], &rules(), 0)),
            vec![("KEY-WORLD-READABLE", "HIGH"), ("PQC-VULNERABLE-KEY", "LOW")]
        );
    }

    #[test]
    fn tls_endpoint() {
        let a = Asset {
            kind: asset::TLS.into(),
            protocols: vec!["TLSv1".into(), "TLSv1.2".into(), "TLSv1.3".into()],
            weak_ciphers: vec!["DES-CBC3-SHA".into()],
            negotiated_group: Some("X25519".into()),
            verify: Some("18 (self-signed certificate)".into()),
            ..Default::default()
        };
        assert_eq!(
            ids(&evaluate("u", std::slice::from_ref(&a), &rules(), 0)),
            vec![
                ("TLS-OLD-PROTOCOL", "HIGH"),
                ("TLS-WEAK-CIPHER", "MEDIUM"),
                ("TLS-CERT-UNVERIFIED", "LOW"),
                ("PQC-TLS-KEX", "MEDIUM")
            ]
        );
        let good = Asset {
            kind: asset::TLS.into(),
            protocols: vec!["TLSv1.2".into(), "TLSv1.3".into()],
            pq_groups: vec!["X25519MLKEM768".into()],
            verify: Some("ok".into()),
            ..Default::default()
        };
        assert!(evaluate("u", &[good], &rules(), 0).is_empty());
        let untested = Asset {
            untested: vec!["耐量子の鍵交換 (...)".into()],
            weak_ciphers: vec![],
            protocols: vec!["TLSv1.3".into()],
            verify: None,
            ..a
        };
        assert!(evaluate("u", &[untested], &rules(), 0).is_empty());
    }

    #[test]
    fn sshd_config() {
        let c = |d: &str, v: &str| Asset {
            kind: asset::CONF.into(),
            config_kind: Some("sshd".into()),
            directive: Some(d.into()),
            value: Some(v.into()),
            ..Default::default()
        };
        let f = evaluate("u", &[c("Ciphers", "aes128-ctr,3des-cbc,aes256-cbc")], &rules(), 0);
        assert_eq!(ids(&f), vec![("SSH-WEAK-ALGORITHM", "HIGH")]);
        assert!(f[0].detail.contains("3des-cbc (廃止された暗号)"));
        assert!(evaluate("u", &[c("Ciphers", "-3des-cbc")], &rules(), 0).is_empty());
        assert_eq!(
            ids(&evaluate("u", &[c("KexAlgorithms", "curve25519-sha256")], &rules(), 0)),
            vec![("PQC-SSH-KEX", "MEDIUM")]
        );
        assert!(
            evaluate("u", &[c("KexAlgorithms", "mlkem768x25519-sha256,curve25519-sha256")], &rules(), 0).is_empty()
        );
        assert!(evaluate("u", &[c("KexAlgorithms", "+diffie-hellman-group14-sha256")], &rules(), 0).is_empty());
        assert_eq!(
            ids(&evaluate("u", &[c("KexAlgorithms", "-sntrup761x25519-sha512@openssh.com")], &rules(), 0)),
            vec![("PQC-SSH-KEX", "MEDIUM")]
        );
        assert_eq!(
            ids(&evaluate("u", &[c("HostKeyAlgorithms", "+ssh-rsa")], &rules(), 0)),
            vec![("SSH-WEAK-ALGORITHM", "MEDIUM")]
        );
    }

    #[test]
    fn web_config() {
        assert_eq!(enabled_protocols("apache", "all -SSLv3 -TLSv1 -TLSv1.1"), vec!["TLSv1.2", "TLSv1.3"]);
        assert_eq!(enabled_protocols("apache", "-all +TLSv1.2"), vec!["TLSv1.2"]);
        assert_eq!(enabled_protocols("nginx", "TLSv1 TLSv1.2"), vec!["TLSv1", "TLSv1.2"]);
        assert_eq!(weak_cipher_tokens("HIGH:!aNULL:!MD5:RC4-SHA"), vec!["RC4-SHA"]);
        assert_eq!(weak_cipher_tokens("ECDHE+AESGCM:!3DES"), Vec::<String>::new());
        assert_eq!(weak_cipher_tokens("DEFAULT:@SECLEVEL=0"), vec!["@SECLEVEL=0"]);
    }

    #[test]
    fn libraries() {
        let l = |fam: &str, v: &str| Asset {
            kind: asset::LIB.into(),
            family: Some(fam.into()),
            version: Some(v.into()),
            ..Default::default()
        };
        assert_eq!(
            ids(&evaluate("u", &[l("openssl", "1.1.1f-1ubuntu2")], &rules(), 0)),
            vec![("LIB-EOL", "LOW"), ("PQC-LIB", "LOW")]
        );
        assert!(evaluate("u", &[l("openssl", "3.5.3-1")], &rules(), 0).is_empty());
        assert_eq!(
            ids(&evaluate("u", &[l("openssh", "1:8.9p1-3ubuntu0.10")], &rules(), 0)),
            vec![("PQC-LIB", "MEDIUM")]
        );
        assert_eq!(ids(&evaluate("u", &[l("openssh", "1:9.6p1-3")], &rules(), 0)), vec![("PQC-LIB", "INFO")]);
    }
}
