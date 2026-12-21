//! 通知の内容 (Report) と通知先

pub mod slack;

use crate::config::Config;
use crate::store::Row;
use anyhow::Result;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct Timing {
    pub unit: String,
    /// (開始, 終了, 成功したか)
    pub scan: Option<(f64, f64, bool)>,
    /// スキャンしなかった理由 (周期内など)
    pub scan_skip: Option<String>,
    pub assets: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct PqcSummary {
    /// (耐量子の鍵交換に応じる TLS エンドポイント, 調べた数)
    pub tls: (usize, usize),
    pub tls_untested: usize,
    /// 版と状態 (例: "OpenSSH 9.6p1: sntrup761x25519 のみ")
    pub libs: Vec<String>,
    /// 量子計算機で破られる鍵 (ノイズ・受容を除く): 種類 → 数
    pub vulnerable: BTreeMap<String, usize>,
    /// 耐量子の鍵 (ML-DSA など)
    pub safe_keys: usize,
    /// 優先して移行するもの (MEDIUM 以上の pqc の検出)
    pub top: Vec<Row>,
    pub top_total: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub host: String,
    pub date: String,
    /// (検出, "new" | "remind")。優先度順
    pub items: Vec<(Row, String)>,
    pub resolved: Vec<Row>,
    /// 未解消 (通知条件内) の重大度ごとの数
    pub open_counts: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
    pub skipped: Vec<(String, String)>,
    pub timings: Vec<Timing>,
    pub failed: Option<String>,
    pub pqc: Option<PqcSummary>,
    /// 暗号に関するニュース (未通知のもの)
    pub news: Vec<crate::news::NewsItem>,
}

impl Report {
    /// 送る内容がない (quiet_when_empty で送らない)。警告 (スキャンの失敗など) やニュースだけでも送る内容に数える。
    /// notify_warnings: false のときは、警告は Report に入らない
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
            && self.resolved.is_empty()
            && self.warnings.is_empty()
            && self.failed.is_none()
            && self.pqc.is_none()
            && self.news.is_empty()
    }
}

/// 終了コード。systemd のユニットや監視で失敗と分かるよう、正常以外は 0 にしない
pub mod exit {
    pub const OK: i32 = 0;
    /// 通知を送れなかった (次回また送る)
    pub const NOTIFY_FAILED: i32 = 1;
    /// 実行そのものが失敗した (設定の誤り・状態 DB が開けないなど)
    pub const FAILED: i32 = 2;
    /// スキャンに失敗した単位がある (前回の資産で評価した)
    pub const SCAN_FAILED: i32 = 3;
}

pub trait Notifier {
    fn name(&self) -> &'static str;
    fn render(&self, rp: &Report) -> serde_json::Value;
    fn send(&self, rp: &Report, dry_run: bool) -> Result<()>;
}

/// 有効な通知先 (通知先を足すときはここに加える)
pub fn enabled(cfg: &Config) -> Vec<Box<dyn Notifier + '_>> {
    let mut v: Vec<Box<dyn Notifier>> = vec![];
    if cfg.notify.slack.enabled {
        v.push(Box::new(slack::Slack { cfg: &cfg.notify.slack, policy: &cfg.notify.policy }));
    }
    v
}
