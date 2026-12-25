//! 設定の読み込みと既定値。未知のキーはエラーにする (綴りの誤りで設定が効かないのを防ぐ)

use crate::util::{parse_duration, parse_size};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SEVERITIES: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

pub fn sev_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(99)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// 通知に出す名前 (既定: hostname)
    pub host_label: Option<String>,
    /// 調べるホストのルート。コンテナでホストの / を /host にマウントしたときは /host
    pub host_root: String,
    pub data_dir: String,
    pub secrets_file: String,
    pub tools: Tools,
    pub resources: Resources,
    pub run: RunCfg,
    pub targets: Vec<Target>,
    pub rules: Rules,
    pub noise: Noise,
    pub notify: Notify,
    pub retention: Retention,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tools {
    /// TLS の調査に使う openssl (既定: PATH から探す)
    pub openssl: String,
    /// s_client に渡す OPENSSL_CONF。既定の builtin はシステムの暗号ポリシー (MinProtocol など) を外し、
    /// RHEL 9 系で禁じられている SHA1 の署名も許す設定を一時ファイルに書いて渡す。相手が古いプロトコルに
    /// 応じるかを確かめられるようにするため。system ならシステムの設定のまま、それ以外はそのファイルのパス
    pub openssl_conf: String,
    /// 1 回の接続の上限時間
    pub tls_timeout: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Resources {
    pub nice: i32,
    /// idle | best-effort | none
    pub ionice_class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RunCfg {
    /// 1 回の run でスキャンに使う時間。超えた単位は翌日に回す
    pub scan_budget: String,
    /// 資産の一覧が every × stale_factor より古くなったら警告
    pub stale_factor: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(untagged)]
pub enum OneOrMany {
    #[default]
    None,
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn list(&self) -> Vec<String> {
        match self {
            OneOrMany::None => vec![],
            OneOrMany::One(s) => vec![s.clone()],
            OneOrMany::Many(v) => v.clone(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.list().is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Target {
    pub id: String,
    /// files | tls | tls-listening | libraries | config
    #[serde(rename = "type")]
    pub kind: String,
    pub enabled: bool,
    pub every: String,
    pub max_runtime: String,
    // files
    pub path: OneOrMany,
    pub path_glob: OneOrMany,
    /// 展開から外すディレクトリ (glob)
    pub skip: Vec<String>,
    /// 走査から外すパス (glob。`*` は `/` にも一致)
    pub exclude: Vec<String>,
    pub max_file_size: String,
    pub max_files: u64,
    pub follow_symlinks: bool,
    /// DEFAULT_EXCLUDES (キャッシュ・node_modules・ツールチェーンなど) を外す
    pub default_excludes: bool,
    // tls
    pub endpoints: Vec<String>,
    // tls-listening
    pub ports: Vec<u16>,
    pub skip_ports: Vec<u16>,
    // config
    pub kinds: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    pub cert_expiry: CertExpiry,
    pub min_rsa_bits: u32,
    pub min_ec_bits: u32,
    /// 他人が読める秘密鍵を検出する
    pub key_world_readable: bool,
    /// 証明書の検証失敗 (自己署名・名前の不一致など) を検出する
    pub tls_verify: bool,
    /// 無効にする規則 (glob。例: ["TLS-NO-TLS13"])
    pub disable: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CertExpiry {
    pub high_days: i64,
    pub medium_days: i64,
    pub low_days: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Noise {
    /// OS のトラストストア (配布される CA 証明書) はノイズ
    pub trust_store: bool,
    pub trust_store_paths: Vec<String>,
    /// 1 ファイルに証明書が bundle_min 枚以上あれば CA バンドルとみなしてノイズ
    pub bundles: bool,
    pub bundle_min: usize,
    /// ドキュメント・テストデータの中の鍵・証明書
    pub sample_paths: Vec<String>,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Notify {
    pub suppress_file: String,
    pub policy: Policy,
    pub pqc: Pqc,
    pub news: News,
    pub slack: Slack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub min_severity: String,
    /// 通知する分類 (expiry / weak / pqc)
    pub categories: Vec<String>,
    /// until_fixed | once
    pub repeat: String,
    pub remind_every: String,
    pub report_resolved: bool,
    pub quiet_when_empty: bool,
    pub notify_warnings: bool,
    pub max_items: usize,
    pub group_by_asset: bool,
    pub report_timings: bool,
    pub report_skipped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pqc {
    /// summary: 移行の準備度を要約して載せる / list: 個々の検出として通知する / off
    pub mode: String,
    /// summary を載せる間隔
    pub every: String,
    pub max_items: usize,
}

/// 暗号に関するニュース (RSS / Atom) を通知に添える
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct News {
    pub enabled: bool,
    /// 海外の RSS / Atom の URL (https のみ)
    pub feeds: Vec<String>,
    /// 日本の RSS / Atom の URL (https のみ)。海外とは別の枠で選ぶ
    pub feeds_ja: Vec<String>,
    /// 1 回の通知に載せる海外の件数
    pub max_items: usize,
    /// 1 回の通知に載せる日本の件数
    pub max_items_ja: usize,
    /// 公開からこの期間以内の記事だけを載せる (例: 24h)
    pub within: String,
    /// Claude API で暗号の運用への影響で採点して優先度の高い順に選び、見出しと要約を日本語にする
    /// (鍵は環境変数 ANTHROPIC_API_KEY など)。false なら新しい順・原文のまま
    pub translate: bool,
    /// フィードの取得 1 件あたりの上限 (秒)
    pub timeout: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Slack {
    pub enabled: bool,
    pub webhook_env: String,
    pub mention: String,
    /// expired / critical / new / any
    pub mention_on: Vec<String>,
    pub timeout: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Retention {
    pub results_days: i64,
    pub logs_days: i64,
}

// ------------------------------------------------------------------ 既定値
impl Default for Config {
    fn default() -> Self {
        Config {
            host_label: None,
            host_root: std::env::var("CBOMOPS_HOST_ROOT").unwrap_or_else(|_| "/".into()),
            data_dir: "/var/lib/cbomops".into(),
            secrets_file: "/etc/cbomops/secrets.env".into(),
            tools: Tools::default(),
            resources: Resources::default(),
            run: RunCfg::default(),
            targets: default_targets(),
            rules: Rules::default(),
            noise: Noise::default(),
            notify: Notify::default(),
            retention: Retention::default(),
        }
    }
}

impl Default for Tools {
    fn default() -> Self {
        Tools { openssl: String::new(), openssl_conf: "builtin".into(), tls_timeout: "5s".into() }
    }
}
impl Default for Resources {
    fn default() -> Self {
        Resources { nice: 19, ionice_class: "idle".into() }
    }
}
impl Default for RunCfg {
    fn default() -> Self {
        RunCfg { scan_budget: "1h".into(), stale_factor: 2.0 }
    }
}
impl Default for Target {
    fn default() -> Self {
        Target {
            id: String::new(),
            kind: String::new(),
            enabled: true,
            every: "1d".into(),
            max_runtime: "20m".into(),
            path: OneOrMany::None,
            path_glob: OneOrMany::None,
            skip: vec![],
            exclude: vec![],
            max_file_size: "1M".into(),
            max_files: 200_000,
            follow_symlinks: false,
            default_excludes: true,
            endpoints: vec![],
            ports: vec![],
            skip_ports: vec![22, 53, 111, 631, 5353],
            kinds: vec![],
        }
    }
}
impl Default for Rules {
    fn default() -> Self {
        Rules {
            cert_expiry: CertExpiry::default(),
            min_rsa_bits: 2048,
            min_ec_bits: 256,
            key_world_readable: true,
            tls_verify: true,
            disable: vec![],
        }
    }
}
impl Default for CertExpiry {
    fn default() -> Self {
        CertExpiry { high_days: 7, medium_days: 30, low_days: 60 }
    }
}
impl Default for Noise {
    fn default() -> Self {
        Noise {
            trust_store: true,
            // 先頭の * はコンテナのイメージ層などの中にあるものにも一致させるため
            trust_store_paths: [
                "*/etc/ssl/certs/*",
                "*/usr/share/ca-certificates/*",
                "*/usr/local/share/ca-certificates/*",
                "*/etc/pki/ca-trust/*",
                "*/usr/share/pki/ca-trust-source/*",
                "*/etc/pki/tls/certs/ca-bundle*",
                "*/etc/pki/tls/cert.pem",
                "*/etc/ca-certificates/*",
                "*/usr/lib/ssl/cert.pem",
                "*/certifi/cacert.pem",
                "*/botocore/cacert.pem",
                "*/node_modules/*",
                "*/.cargo/registry/*",
                "*/go/pkg/mod/*",
                "*/jre/lib/security/cacerts",
            ]
            .map(String::from)
            .to_vec(),
            bundles: true,
            bundle_min: 5,
            sample_paths: [
                "/usr/share/doc/*",
                "*/test/*",
                "*/tests/*",
                "*/testdata/*",
                "*/test-data/*",
                "*/examples/*",
                "*/fixtures/*",
            ]
            .map(String::from)
            .to_vec(),
            paths: vec![],
        }
    }
}
impl Default for Notify {
    fn default() -> Self {
        Notify {
            suppress_file: "/etc/cbomops/accepted.tsv".into(),
            policy: Policy::default(),
            pqc: Pqc::default(),
            news: News::default(),
            slack: Slack::default(),
        }
    }
}
impl Default for Policy {
    fn default() -> Self {
        Policy {
            min_severity: "MEDIUM".into(),
            categories: vec!["expiry".into(), "weak".into()],
            repeat: "until_fixed".into(),
            remind_every: "1d".into(),
            report_resolved: true,
            quiet_when_empty: true,
            notify_warnings: true,
            max_items: 30,
            group_by_asset: true,
            report_timings: true,
            report_skipped: true,
        }
    }
}
impl Default for Pqc {
    fn default() -> Self {
        Pqc { mode: "summary".into(), every: "7d".into(), max_items: 10 }
    }
}
impl Default for News {
    fn default() -> Self {
        News {
            enabled: true,
            feeds: [
                "https://blog.cloudflare.com/tag/cryptography/rss/",
                "https://openssl-library.org/post/index.xml",
                "https://letsencrypt.org/feed.xml",
            ]
            .map(String::from)
            .to_vec(),
            feeds_ja: [
                "https://www.digital.go.jp/rss/news.xml",
                "https://www.ipa.go.jp/security/alert-rss.rdf",
                "https://www.jpcert.or.jp/rss/jpcert-all.rdf",
            ]
            .map(String::from)
            .to_vec(),
            max_items: 3,
            max_items_ja: 3,
            within: "24h".into(),
            translate: true,
            timeout: 20,
        }
    }
}
impl Default for Slack {
    fn default() -> Self {
        Slack {
            enabled: true,
            webhook_env: "SLACK_WEBHOOK_URL".into(),
            mention: "<!here>".into(),
            mention_on: vec!["expired".into(), "critical".into()],
            timeout: 20,
        }
    }
}
impl Default for Retention {
    fn default() -> Self {
        Retention { results_days: 14, logs_days: 14 }
    }
}

/// files の走査で外す重いディレクトリ (暗号資産はまず置かれない)。default_excludes: false で外せる
pub const DEFAULT_EXCLUDES: [&str; 23] = [
    "*/.cache",
    "*/.local/share/Trash",
    "*/node_modules",
    "*/.npm",
    "*/.rustup",
    "*/.cargo/registry",
    "*/.cargo/git",
    "*/go/pkg",
    "*/target/debug",
    "*/target/release",
    "*/.venv",
    "*/venv",
    "*/__pycache__",
    "*/snap",
    "*/.vscode-server",
    "*/.vscode/extensions",
    "*/.config/google-chrome",
    "*/.config/chromium",
    "*/.mozilla",
    "*/site-packages",
    "*/.local/go",
    "*/.local/lib/python*",
    "*/.local/share/containers",
];

fn t(id: &str, kind: &str) -> Target {
    Target { id: id.into(), kind: kind.into(), ..Default::default() }
}

pub fn default_targets() -> Vec<Target> {
    vec![
        Target {
            path: OneOrMany::Many(["/etc", "/usr/local/etc", "/opt", "/srv", "/root"].map(String::from).to_vec()),
            ..t("system-files", "files")
        },
        Target { path_glob: OneOrMany::One("/home/*".into()), ..t("home", "files") },
        t("listening", "tls-listening"),
        t("libs", "libraries"),
        t("config", "config"),
    ]
}

pub const TARGET_KINDS: [&str; 5] = ["files", "tls", "tls-listening", "libraries", "config"];
pub const CONFIG_KINDS: [&str; 5] = ["sshd", "nginx", "apache", "crypto-policies", "openssl"];

/// 設定ファイルを探す: -c、$CBOMOPS_CONFIG、/etc/cbomops/config.yaml の順
pub fn find_config(arg: Option<&str>) -> Option<PathBuf> {
    if let Some(a) = arg {
        return Some(PathBuf::from(a));
    }
    if let Ok(e) = std::env::var("CBOMOPS_CONFIG")
        && !e.is_empty()
    {
        return Some(PathBuf::from(e));
    }
    let p = PathBuf::from("/etc/cbomops/config.yaml");
    p.exists().then_some(p)
}

pub fn load(path: Option<&Path>) -> Result<Config> {
    let cfg: Config = match path {
        Some(p) => {
            let text = std::fs::read_to_string(p).with_context(|| format!("設定を読めない: {}", p.display()))?;
            if text.trim().is_empty() {
                Config::default()
            } else {
                serde_yaml::from_str(&text).with_context(|| format!("設定の書式が不正: {}", p.display()))?
            }
        }
        None => Config::default(),
    };
    validate(&cfg)?;
    Ok(cfg)
}

pub fn validate(c: &Config) -> Result<()> {
    let mut ids = std::collections::HashSet::new();
    for t in &c.targets {
        if t.id.is_empty() {
            bail!("targets: id がない項目がある");
        }
        if t.id.contains(['|', '/', ' ']) {
            bail!("targets.{}: id に | / 空白は使えない", t.id);
        }
        if !ids.insert(&t.id) {
            bail!("targets.{}: id が重複している", t.id);
        }
        if !TARGET_KINDS.contains(&t.kind.as_str()) {
            bail!("targets.{}: type は {} のどれか (指定: {:?})", t.id, TARGET_KINDS.join(" / "), t.kind);
        }
        parse_duration(&t.every).with_context(|| format!("targets.{}.every", t.id))?;
        parse_duration(&t.max_runtime).with_context(|| format!("targets.{}.max_runtime", t.id))?;
        parse_size(&t.max_file_size).with_context(|| format!("targets.{}.max_file_size", t.id))?;
        match t.kind.as_str() {
            "files" if t.path.is_empty() && t.path_glob.is_empty() => {
                bail!("targets.{}: files には path か path_glob が必要", t.id)
            }
            "tls" if t.endpoints.is_empty() => bail!("targets.{}: tls には endpoints が必要", t.id),
            "config" => {
                for k in &t.kinds {
                    if !CONFIG_KINDS.contains(&k.as_str()) {
                        bail!("targets.{}.kinds: {} のどれか (指定: {k:?})", t.id, CONFIG_KINDS.join(" / "));
                    }
                }
            }
            _ => {}
        }
        for e in t.endpoints.iter().filter(|_| t.kind == "tls") {
            crate::scan::tls::parse_endpoint(e).with_context(|| format!("targets.{}.endpoints", t.id))?;
        }
    }
    let p = &c.notify.policy;
    if !SEVERITIES.contains(&p.min_severity.as_str()) {
        bail!("notify.policy.min_severity は {} のどれか", SEVERITIES.join(" / "));
    }
    for k in &p.categories {
        if !["expiry", "weak", "pqc"].contains(&k.as_str()) {
            bail!("notify.policy.categories: expiry / weak / pqc のどれか (指定: {k:?})");
        }
    }
    if !["until_fixed", "once"].contains(&p.repeat.as_str()) {
        bail!("notify.policy.repeat は until_fixed / once");
    }
    parse_duration(&p.remind_every).context("notify.policy.remind_every")?;
    if !["summary", "list", "off"].contains(&c.notify.pqc.mode.as_str()) {
        bail!("notify.pqc.mode は summary / list / off");
    }
    parse_duration(&c.notify.pqc.every).context("notify.pqc.every")?;
    for (name, feeds) in [("feeds", &c.notify.news.feeds), ("feeds_ja", &c.notify.news.feeds_ja)] {
        for f in feeds {
            if !crate::news::is_https_url(f) {
                bail!("notify.news.{name}: https の URL にする (指定: {f:?})");
            }
        }
    }
    let within = parse_duration(&c.notify.news.within).context("notify.news.within")?;
    if within <= 0 || within > crate::news::MAX_WITHIN_SEC {
        bail!("notify.news.within は 0 より長く、30d 以下にする (例: 24h)");
    }
    parse_duration(&c.run.scan_budget).context("run.scan_budget")?;
    parse_duration(&c.tools.tls_timeout).context("tools.tls_timeout")?;
    if !["idle", "best-effort", "none"].contains(&c.resources.ionice_class.as_str()) {
        bail!("resources.ionice_class は idle / best-effort / none");
    }
    for m in &c.notify.slack.mention_on {
        if !["expired", "critical", "new", "any"].contains(&m.as_str()) {
            bail!("notify.slack.mention_on: expired / critical / new / any のどれか (指定: {m:?})");
        }
    }
    let e = &c.rules.cert_expiry;
    if !(e.high_days <= e.medium_days && e.medium_days <= e.low_days) {
        bail!("rules.cert_expiry: high_days <= medium_days <= low_days にする");
    }
    Ok(())
}

impl Config {
    pub fn host_label(&self) -> String {
        self.host_label.clone().unwrap_or_else(crate::host::hostname)
    }
    pub fn data(&self) -> PathBuf {
        PathBuf::from(&self.data_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate() {
        validate(&Config::default()).unwrap();
    }

    #[test]
    fn news_within_is_bounded() {
        // 通知済みの記録 (news::KEEP_SEEN_SEC) より長いと、記録が消えたあとに同じ記事をまた載せる
        let with = |w: &str| {
            let mut c = Config::default();
            c.notify.news.within = w.into();
            validate(&c)
        };
        assert!(with("30d").is_ok());
        assert!(with("31d").is_err());
        assert!(with("90d").is_err());
        assert!(with("0").is_err());
    }

    #[test]
    fn unknown_key_is_error() {
        let e = serde_yaml::from_str::<Config>("notify: {policy: {min_severty: HIGH}}").unwrap_err();
        assert!(e.to_string().contains("min_severty"), "{e}");
    }

    #[test]
    fn partial_override_keeps_defaults() {
        let c: Config = serde_yaml::from_str(
            "notify: {policy: {min_severity: HIGH}}\ntargets:\n  - {id: web, type: tls, endpoints: ['example.com:443']}\n",
        )
        .unwrap();
        validate(&c).unwrap();
        assert_eq!(c.notify.policy.min_severity, "HIGH");
        assert_eq!(c.notify.policy.remind_every, "1d");
        assert_eq!(c.targets.len(), 1);
        assert_eq!(c.targets[0].every, "1d");
    }

    #[test]
    fn default_targets_scan_daily() {
        // 周期の長い単位があると、消したファイルの検出が次のスキャンまで解消されずに催促され続ける
        for t in default_targets() {
            assert_eq!(t.every, "1d", "{}", t.id);
        }
    }

    #[test]
    fn bad_values() {
        let bad = [
            "targets: [{id: a, type: dir, path: /x}]",
            "targets: [{id: a, type: files}]",
            "targets: [{id: a, type: tls, endpoints: ['nohost']}]",
            "targets: [{id: a, type: config, kinds: [postfix]}]",
            "notify: {policy: {min_severity: SEVERE}}",
            "notify: {pqc: {mode: loud}}",
            "rules: {cert_expiry: {high_days: 40}}",
        ];
        for y in bad {
            let c: Config = serde_yaml::from_str(y).unwrap();
            assert!(validate(&c).is_err(), "{y}");
        }
    }
}

#[cfg(test)]
mod example_tests {
    #[test]
    fn shipped_configs_load() {
        for f in ["config/cbomops.example.yaml", "config/local-dev.yaml", "container/config.yaml"] {
            let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(f);
            if p.exists() {
                super::load(Some(&p)).unwrap_or_else(|e| panic!("{f}: {e:#}"));
            }
        }
    }
}
