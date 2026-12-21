//! 検出の分類 (ノイズ / 受容 / 有効) と、通知するかどうかの判定

use crate::asset::Asset;
use crate::config::{Config, Policy, sev_rank};
use crate::rules::Finding;
use crate::store::Row;
use crate::util::{fnmatch, parse_duration, parse_iso};

#[derive(Debug, Clone, PartialEq)]
pub struct Accept {
    pub rule: String,
    pub unit: String,
    pub asset: String,
    pub until: Option<chrono::NaiveDate>,
    pub reason: String,
}

/// 書式 (空白区切り): rule(glob)  unit(glob)  資産(glob。場所・名前・id のどれかに一致)  期限(YYYY-MM-DD か -)  理由...
pub fn load_accepts(path: &str) -> Vec<Accept> {
    let mut out = vec![];
    let Ok(text) = std::fs::read_to_string(path) else { return out };
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = l.splitn(5, char::is_whitespace).filter(|s| !s.is_empty()).collect();
        let parts: Vec<&str> = if parts.len() < 5 { l.split_whitespace().collect() } else { parts };
        if parts.len() < 4 {
            log::warn!("{path}:{}: 列が足りない (無視): {l}", n + 1);
            continue;
        }
        let until = if parts[3] == "-" {
            None
        } else {
            match chrono::NaiveDate::parse_from_str(parts[3], "%Y-%m-%d") {
                Ok(d) => Some(d),
                Err(_) => {
                    log::warn!("{path}:{}: 期限の書式が不正 (YYYY-MM-DD か -。無視): {l}", n + 1);
                    continue;
                }
            }
        };
        out.push(Accept {
            rule: parts[0].into(),
            unit: parts[1].into(),
            asset: parts[2].into(),
            until,
            reason: parts.get(4..).map(|r| r.join(" ")).unwrap_or_default().trim().into(),
        });
    }
    out
}

pub struct Classifier<'a> {
    cfg: &'a Config,
    today: chrono::NaiveDate,
    accepts: Vec<Accept>,
    pub expired_accepts: Vec<String>,
}

impl<'a> Classifier<'a> {
    pub fn new(cfg: &'a Config, today: chrono::NaiveDate) -> Self {
        Classifier { cfg, today, accepts: load_accepts(&cfg.notify.suppress_file), expired_accepts: vec![] }
    }

    /// active | noise:<理由> | suppressed:<理由>
    pub fn classify(&mut self, f: &Finding, a: Option<&Asset>) -> String {
        let n = &self.cfg.noise;
        let path = f.location.split(':').next().unwrap_or(&f.location);
        let on_disk = f.location.starts_with('/');
        if on_disk && n.trust_store && n.trust_store_paths.iter().any(|p| fnmatch(path, p)) {
            return "noise:trust-store".into();
        }
        if on_disk
            && n.bundles
            && let Some(b) = a.and_then(|a| a.bundle_size)
            && b >= n.bundle_min.max(2)
        {
            return format!("noise:bundle({b})");
        }
        if on_disk && n.sample_paths.iter().any(|p| fnmatch(path, p)) {
            return "noise:sample".into();
        }
        if n.paths.iter().any(|p| fnmatch(&f.location, p) || fnmatch(path, p)) {
            return "noise:path".into();
        }
        for ac in &self.accepts {
            let asset_hit = [&f.location, &f.asset_name, &f.asset_id].iter().any(|x| fnmatch(x, &ac.asset))
                || fnmatch(path, &ac.asset);
            if fnmatch(&f.rule, &ac.rule) && fnmatch(&f.unit, &ac.unit) && asset_hit {
                if ac.until.is_some_and(|u| u < self.today) {
                    if !self.expired_accepts.contains(&f.key) {
                        self.expired_accepts.push(f.key.clone());
                    }
                    continue; // 期限切れは通常の検出に戻す
                }
                return "suppressed:accepted".into();
            }
        }
        "active".into()
    }
}

/// 通知条件 (分類・重大度) を満たすか
pub fn eligible(f: &Finding, pol: &Policy, pqc_mode: &str) -> bool {
    let cat_ok = if f.category == "pqc" {
        // pqc は notify.pqc.mode: list か、categories に pqc を入れたときだけ個別に通知する
        pqc_mode == "list" || (pqc_mode != "off" && pol.categories.iter().any(|c| c == "pqc"))
    } else {
        pol.categories.contains(&f.category)
    };
    cat_ok && sev_rank(&f.severity) <= sev_rank(&pol.min_severity)
}

/// 通知するなら "new" / "remind"
pub fn should_notify(r: &Row, pol: &Policy, now: i64) -> Option<&'static str> {
    if r.state != "open" || !r.eligible || !r.class.starts_with("active") {
        return None;
    }
    let Some(last) = r.last_notified.as_deref().and_then(parse_iso) else {
        return Some("new");
    };
    if pol.repeat == "once" {
        return None;
    }
    let gap = parse_duration(&pol.remind_every).ok().filter(|g| *g > 0).unwrap_or(86400);
    // 毎日同じ時刻に動かすので 1 時間の余裕を持たせる
    (now - last >= gap - 3600).then_some("remind")
}

pub fn sort_key(f: &Finding) -> (usize, u8, i64, String, String) {
    let cat = match f.category.as_str() {
        "expiry" => 0,
        "weak" => 1,
        _ => 2,
    };
    (sev_rank(&f.severity), cat, f.days_left.unwrap_or(i64::MAX), f.rule.clone(), f.location.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fnd(rule: &str, cat: &str, sev: &str, loc: &str) -> Finding {
        Finding {
            key: format!("u|{rule}|{loc}"),
            unit: "u".into(),
            rule: rule.into(),
            category: cat.into(),
            severity: sev.into(),
            location: loc.into(),
            asset_id: loc.into(),
            asset_name: "web".into(),
            ..Default::default()
        }
    }

    #[test]
    fn accepts_and_noise() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("accepted.tsv");
        std::fs::write(
            &p,
            "# comment\nTLS-CERT-UNVERIFIED * tls://127.0.0.1:* - 内部 CA\nCERT-EXPIRING u /etc/old/* 2000-01-01 期限切れ\nbad line\n",
        )
        .unwrap();
        let mut cfg = Config::default();
        cfg.notify.suppress_file = p.to_string_lossy().into();
        let mut c = Classifier::new(&cfg, chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap());
        assert_eq!(
            c.classify(&fnd("TLS-CERT-UNVERIFIED", "weak", "LOW", "tls://127.0.0.1:443"), None),
            "suppressed:accepted"
        );
        assert_eq!(c.classify(&fnd("CERT-EXPIRING", "expiry", "LOW", "/etc/old/a.pem"), None), "active");
        assert_eq!(c.expired_accepts, vec!["u|CERT-EXPIRING|/etc/old/a.pem".to_string()]);
        assert_eq!(
            c.classify(&fnd("CERT-EXPIRED", "expiry", "CRITICAL", "/etc/ssl/certs/x.pem"), None),
            "noise:trust-store"
        );
        assert_eq!(
            c.classify(&fnd("CERT-EXPIRED", "expiry", "CRITICAL", "/srv/app/tests/k.pem"), None),
            "noise:sample"
        );
        let bundle = Asset { bundle_size: Some(40), ..Default::default() };
        assert_eq!(
            c.classify(&fnd("CERT-EXPIRED", "expiry", "CRITICAL", "/srv/ca.pem"), Some(&bundle)),
            "noise:bundle(40)"
        );
        // TLS の接続先はトラストストアの判定をしない
        assert_eq!(c.classify(&fnd("TLS-OLD-PROTOCOL", "weak", "HIGH", "tls://10.0.0.1:443"), None), "active");
    }

    #[test]
    fn eligibility() {
        let pol = Policy::default();
        assert!(eligible(&fnd("X", "expiry", "MEDIUM", "/a"), &pol, "summary"));
        assert!(!eligible(&fnd("X", "expiry", "LOW", "/a"), &pol, "summary"));
        assert!(!eligible(&fnd("X", "pqc", "MEDIUM", "/a"), &pol, "summary"));
        assert!(eligible(&fnd("X", "pqc", "MEDIUM", "/a"), &pol, "list"));
    }

    #[test]
    fn remind() {
        let pol = Policy::default();
        let mut r = Row { state: "open".into(), eligible: true, class: "active".into(), ..Default::default() };
        let now = 1_800_000_000;
        assert_eq!(should_notify(&r, &pol, now), Some("new"));
        r.last_notified = Some(crate::util::iso(now - 86400 + 1800));
        assert_eq!(should_notify(&r, &pol, now), Some("remind"));
        r.last_notified = Some(crate::util::iso(now - 3600 * 5));
        assert_eq!(should_notify(&r, &pol, now), None);
        r.class = "noise:sample".into();
        r.last_notified = None;
        assert_eq!(should_notify(&r, &pol, now), None);
    }
}
