//! Slack Incoming Webhook への通知 (Block Kit)

use super::{Notifier, PqcSummary, Report, Timing};
use crate::config::{Policy, sev_rank};
use crate::store::Row;
use crate::util::{fmt_duration, local};
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

const MAX_TEXT: usize = 2900; // section の text は 3000 文字まで
const MAX_BLOCKS: usize = 48; // 1 メッセージ 50 ブロックまで

pub fn sev_icon(s: &str) -> &'static str {
    match s {
        "CRITICAL" => ":red_circle:",
        "HIGH" => ":large_orange_circle:",
        "MEDIUM" => ":large_yellow_circle:",
        "LOW" => ":white_circle:",
        _ => ":information_source:",
    }
}

pub fn rule_label(r: &str) -> &'static str {
    match r {
        "CERT-EXPIRED" => "証明書の期限切れ",
        "CERT-EXPIRING" => "証明書の期限が近い",
        "CERT-NOT-YET-VALID" => "証明書がまだ有効でない",
        "CERT-WEAK-SIGNATURE" => "弱い署名",
        "CERT-WEAK-KEY" | "KEY-WEAK" => "弱い鍵",
        "DH-WEAK-PARAMS" => "弱い DH パラメータ",
        "KEY-WORLD-READABLE" => "秘密鍵のパーミッション",
        "TLS-OLD-PROTOCOL" | "CONF-OLD-PROTOCOL" => "古いプロトコル",
        "TLS-WEAK-CIPHER" | "CONF-WEAK-CIPHER" => "弱い暗号スイート",
        "TLS-NO-TLS13" => "TLS 1.3 なし",
        "TLS-CERT-UNVERIFIED" => "証明書を検証できない",
        "SSH-WEAK-ALGORITHM" => "SSH の弱い方式",
        "CRYPTO-POLICY-LEGACY" => "暗号ポリシー",
        "LIB-EOL" => "サポート終了",
        r if r.starts_with("PQC-") => "PQC",
        _ => "検出",
    }
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).collect::<String>() + "…" }
}

fn where_(r: &Row) -> String {
    format!("\n      _{}_ `{}`", esc(&r.f.unit), esc(&trunc(&r.f.location, 120)))
}

fn tag(kind: &str, r: &Row) -> String {
    if kind == "remind" { format!("未対応 {}〜", r.first_seen) } else { ":new:".into() }
}

/// 同じ資産の検出を 1 行にまとめる (先頭が最も重大なもの)
fn group_line(g: &[(Row, String)], with_fix: bool) -> String {
    let (r, kind) = &g[0];
    let labels: Vec<&str> = {
        let mut v: Vec<&str> = g.iter().map(|(x, _)| rule_label(&x.f.rule)).collect();
        v.dedup();
        v
    };
    let details: Vec<String> = g.iter().map(|(x, _)| esc(&trunc(&x.f.detail, 200))).collect();
    let mut s = format!(
        "{} *{}* `{}` {}",
        sev_icon(&r.f.severity),
        labels.join(" / "),
        esc(&trunc(&r.f.asset_name, 80)),
        details.join(" / ")
    );
    let new = g.iter().any(|(_, k)| k == "new");
    s += "  ";
    s += &if new {
        ":new:".to_string()
    } else {
        tag(kind, g.iter().min_by(|a, b| a.0.first_seen.cmp(&b.0.first_seen)).map(|x| &x.0).unwrap())
    };
    s += &where_(r);
    if with_fix && new && !r.f.fix.is_empty() {
        s += &format!("\n      :bulb: {}", esc(&trunc(&r.f.fix, 160)));
    }
    s
}

fn chunks(lines: &[String]) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    for l in lines {
        if cur.chars().count() + l.chars().count() + 1 > MAX_TEXT && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        cur += l;
        cur.push('\n');
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn section(t: &str) -> Value {
    json!({"type": "section", "text": {"type": "mrkdwn", "text": t}})
}

fn step(t: &Timing) -> String {
    let scan = match (t.scan, &t.scan_skip) {
        (Some((s, e, ok)), _) => format!(
            "{}スキャン {}〜{} ({})",
            if ok { "" } else { ":x: " },
            local(s as i64, "%H:%M:%S"),
            local(e as i64, "%H:%M:%S"),
            fmt_duration(e - s)
        ),
        (None, Some(why)) => format!("スキャン {}", esc(why)),
        _ => "スキャン なし".into(),
    };
    format!("`{}`  {scan}{}", esc(&t.unit), t.assets.map(|n| format!(" / 資産 {n}")).unwrap_or_default())
}

pub fn pqc_lines(p: &PqcSummary) -> Vec<String> {
    let mut l = vec!["*耐量子暗号 (PQC) への移行*".to_string()];
    let (ok, total) = p.tls;
    if total > 0 {
        l.push(format!(
            ":globe_with_meridians: TLS: 耐量子の鍵交換に応じる {ok} / {total} エンドポイント{}",
            if p.tls_untested > 0 { format!(" (未確認 {})", p.tls_untested) } else { String::new() }
        ));
    }
    for x in &p.libs {
        l.push(format!(":package: {}", esc(x)));
    }
    if !p.vulnerable.is_empty() {
        let v: Vec<String> = p.vulnerable.iter().map(|(k, n)| format!("{k} {n}")).collect();
        l.push(format!(
            ":key: 量子計算機で破られる鍵: {}{}",
            v.join(" / "),
            if p.safe_keys > 0 { format!(" (耐量子 {})", p.safe_keys) } else { String::new() }
        ));
    }
    for r in &p.top {
        l.push(format!(
            "{} {} `{}`{}",
            sev_icon(&r.f.severity),
            esc(&trunc(&r.f.detail, 160)),
            esc(&trunc(&r.f.asset_name, 60)),
            where_(r)
        ));
    }
    if p.top_total > p.top.len() {
        l.push(format!("…ほか {} 件 (`cbomops findings --category pqc` で一覧)", p.top_total - p.top.len()));
    }
    l
}

/// ニュースの 1 つの枠 (海外 / 日本)。items は優先度の高い順
pub fn news_lines(region: crate::news::Region, items: &[&crate::news::NewsItem]) -> Vec<String> {
    use crate::news::Region;
    let head = match region {
        Region::World => "*暗号のニュース*",
        Region::Japan => "*暗号のニュース (日本)*",
    };
    let mut l = vec![head.to_string()];
    for i in items {
        // リンクは news::safe_link で < > | 空白を含まないものに限っている。
        // 海外の記事で訳がなければ原文と分かるようにする (日本の記事はもともと日本語)
        let (title, summary, orig) = match &i.ja {
            Some((t, s)) => (t.as_str(), s.as_str(), ""),
            None if i.region == Region::World => (i.title.as_str(), "", " _(原文)_"),
            None => (i.title.as_str(), "", ""),
        };
        let mut s = format!(
            ":newspaper: <{}|{}>{orig}  _{} {}_",
            i.link,
            esc(&trunc(title, 150)),
            esc(&i.source),
            local(i.published, "%m/%d")
        );
        if !summary.is_empty() {
            s += &format!("\n      {}", esc(&trunc(summary, 200)));
        }
        l.push(s);
    }
    l
}

pub struct Slack<'a> {
    pub cfg: &'a crate::config::Slack,
    pub policy: &'a Policy,
}

impl Notifier for Slack<'_> {
    fn name(&self) -> &'static str {
        "slack"
    }

    fn render(&self, rp: &Report) -> Value {
        let pol = self.policy;
        let new = rp.items.iter().filter(|(_, k)| k == "new").count();
        let rem = rp.items.len() - new;
        let title = format!("CBOM {} {}", rp.host, rp.date);
        let mut summary = if let Some(f) = &rp.failed {
            format!(":x: ジョブ失敗: {f}")
        } else if !rp.items.is_empty() {
            format!("通知 {} 件 (新規 {new} / 継続 {rem})", rp.items.len())
        } else {
            "通知対象なし".into()
        };
        if !rp.resolved.is_empty() {
            summary += &format!(" / 解消 {} 件", rp.resolved.len());
        }
        let mut blocks = vec![json!({"type": "header", "text": {"type": "plain_text", "text": trunc(&title, 150)}})];
        let on = &self.cfg.mention_on;
        let hit = rp.failed.is_some()
            || rp.items.iter().any(|(r, k)| {
                (on.iter().any(|m| m == "expired") && r.f.rule == "CERT-EXPIRED")
                    || (on.iter().any(|m| m == "critical") && r.f.severity == "CRITICAL")
                    || (on.iter().any(|m| m == "new") && k == "new")
                    || on.iter().any(|m| m == "any")
            });
        let mention =
            if !self.cfg.mention.is_empty() && hit { format!("{} ", self.cfg.mention) } else { String::new() };
        blocks.push(section(&(mention + &summary)));
        let ctx: Vec<String> = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
            .iter()
            .filter_map(|s| rp.open_counts.get(*s).filter(|n| **n > 0).map(|n| format!("{s} {n}")))
            .collect();
        if !ctx.is_empty() {
            blocks.push(json!({"type": "context", "elements": [
                {"type": "mrkdwn", "text": format!("未解消 (通知条件内): {}", ctx.join(" / "))}]}));
        }

        // 検出 (同じ資産のものはまとめる。rp.items は優先度順)
        let groups: Vec<Vec<(Row, String)>> = if pol.group_by_asset {
            let mut order: Vec<String> = vec![];
            let mut m: std::collections::HashMap<String, Vec<(Row, String)>> = Default::default();
            for (r, k) in &rp.items {
                let g = format!("{}|{}", r.f.unit, r.f.asset_id);
                if !m.contains_key(&g) {
                    order.push(g.clone());
                }
                m.entry(g).or_default().push((r.clone(), k.clone()));
            }
            order.into_iter().map(|g| m.remove(&g).unwrap()).collect()
        } else {
            rp.items.iter().map(|x| vec![x.clone()]).collect()
        };
        let maxn = pol.max_items.max(1);
        let mut lines: Vec<String> = groups.iter().take(maxn).map(|g| group_line(g, true)).collect();
        if groups.len() > maxn {
            let rest: usize = groups[maxn..].iter().map(|g| g.len()).sum();
            lines.push(format!("…ほか {rest} 件 (`cbomops findings` で一覧)"));
        }
        for c in chunks(&lines) {
            blocks.push(section(&c));
        }
        if !rp.resolved.is_empty() {
            let mut rl: Vec<String> = rp
                .resolved
                .iter()
                .take(15)
                .map(|r| {
                    format!(
                        ":white_check_mark: {} `{}` _{}_",
                        rule_label(&r.f.rule),
                        esc(&trunc(&r.f.asset_name, 60)),
                        esc(&r.f.unit)
                    )
                })
                .collect();
            if rp.resolved.len() > 15 {
                rl.push(format!("…ほか {} 件", rp.resolved.len() - 15));
            }
            blocks.push(json!({"type": "divider"}));
            let mut all = vec!["*解消 (更新・設定変更・削除済み)*".to_string()];
            all.extend(rl);
            for c in chunks(&all) {
                blocks.push(section(&c));
            }
        }
        if let Some(p) = &rp.pqc {
            blocks.push(json!({"type": "divider"}));
            for c in chunks(&pqc_lines(p)) {
                blocks.push(section(&c));
            }
        }
        for region in [crate::news::Region::World, crate::news::Region::Japan] {
            let v: Vec<&crate::news::NewsItem> = rp.news.iter().filter(|i| i.region == region).collect();
            if v.is_empty() {
                continue;
            }
            blocks.push(json!({"type": "divider"}));
            for c in chunks(&news_lines(region, &v)) {
                blocks.push(section(&c));
            }
        }
        if !rp.skipped.is_empty() {
            let mut sl = vec!["*調査対象外*".to_string()];
            sl.extend(rp.skipped.iter().take(20).map(|(n, why)| format!(":no_entry_sign: `{}` {}", esc(n), esc(why))));
            if rp.skipped.len() > 20 {
                sl.push(format!("…ほか {} 件", rp.skipped.len() - 20));
            }
            blocks.push(json!({"type": "divider"}));
            for c in chunks(&sl) {
                blocks.push(section(&c));
            }
        }
        if !rp.warnings.is_empty() {
            let w: Vec<String> = rp.warnings.iter().map(|w| format!(":warning: {}", esc(w))).collect();
            blocks.push(json!({"type": "divider"}));
            for c in chunks(&w) {
                blocks.push(section(&c));
            }
        }
        if !rp.timings.is_empty() {
            let mut tl = vec!["*調査時間* (開始〜終了)".to_string()];
            tl.extend(rp.timings.iter().map(step));
            blocks.push(json!({"type": "divider"}));
            for c in chunks(&tl) {
                blocks.push(section(&c));
            }
        }
        if blocks.len() > MAX_BLOCKS {
            blocks.truncate(MAX_BLOCKS - 1);
            blocks.push(json!({"type": "context", "elements": [{"type": "mrkdwn", "text": "(長すぎるため省略)"}]}));
        }
        json!({"text": format!("{title}: {summary}"), "blocks": blocks})
    }

    fn send(&self, rp: &Report, dry_run: bool) -> Result<()> {
        let payload = self.render(rp);
        if dry_run {
            println!("{}", serde_json::to_string_pretty(&payload)?);
            return Ok(());
        }
        let env = if self.cfg.webhook_env.is_empty() { "SLACK_WEBHOOK_URL" } else { &self.cfg.webhook_env };
        let url = std::env::var(env).map_err(|_| anyhow!("Slack の Webhook URL がない (環境変数 {env})"))?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(self.cfg.timeout.max(1))))
            .http_status_as_error(false)
            .build()
            .into();
        let mut resp =
            agent.post(&url).header("Content-Type", "application/json").send(payload.to_string().as_bytes())?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if status != 200 || !(body.trim() == "ok" || body.trim().is_empty()) {
            bail!("Slack 応答: {status} {}", trunc(&body, 200));
        }
        Ok(())
    }
}

/// 重大度の最も高いものが先頭になるように
pub fn top_severity<'a>(it: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    it.min_by_key(|s| sev_rank(s))
}
