//! スキャン対象の展開 (path_glob・待ち受けポートを具体的な単位に分ける) と実行周期の判定

use crate::config::{Config, Target};
use crate::host;
use crate::scan::tls;
use crate::util::{fnmatch, parse_duration, safe_name};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Unit {
    /// 状態 DB・ファイル名に使う一意な名前
    pub id: String,
    /// 設定上の target id
    pub group: String,
    pub kind: String,
    /// files の走査の起点 (ホスト上のパス)
    pub roots: Vec<String>,
    pub endpoints: Vec<(String, u16)>,
    pub every: i64,
    /// 中身が変わったら周期前でも作り直す (tls-listening のポートの組)
    pub digest: String,
    pub target: Target,
}

impl Unit {
    pub fn source(&self) -> String {
        match self.kind.as_str() {
            "files" => self.roots.join(" "),
            "tls" | "tls-listening" => {
                let v: Vec<String> = self.endpoints.iter().map(|(h, p)| tls::endpoint_name(h, *p)).collect();
                if v.len() > 6 { format!("{} ほか{}件", v[..6].join(" "), v.len() - 6) } else { v.join(" ") }
            }
            "config" if !self.target.kinds.is_empty() => self.target.kinds.join(","),
            "config" => "sshd,nginx,apache,crypto-policies,openssl".into(),
            _ => "dpkg / rpm".into(),
        }
    }
}

/// (単位の一覧, 展開に失敗した target id)。skipped に調査対象から外したものを (名前, 理由) で足す
pub fn expand(cfg: &Config, skipped: &mut Vec<(String, String)>) -> (Vec<Unit>, Vec<String>) {
    let mut units = vec![];
    let failed = vec![];
    for t in &cfg.targets {
        if !t.enabled {
            skipped.push((t.id.clone(), "無効 (enabled: false)".into()));
            continue;
        }
        let every = parse_duration(&t.every).unwrap_or(86400);
        let mk = |id: String| Unit {
            id,
            group: t.id.clone(),
            kind: t.kind.clone(),
            roots: vec![],
            endpoints: vec![],
            every,
            digest: String::new(),
            target: t.clone(),
        };
        match t.kind.as_str() {
            "files" => {
                let mut paths = t.path.list();
                let globs = t.path_glob.list();
                for g in &globs {
                    let mut found: Vec<String> = glob::glob(&host::hpath(g).to_string_lossy())
                        .map(|it| it.flatten().filter(|p| p.is_dir()).map(|p| host::unhpath(&p)).collect())
                        .unwrap_or_default();
                    found.sort();
                    paths.extend(found);
                }
                let multi = !globs.is_empty();
                let mut kept = vec![];
                for p in paths {
                    let p = if p.len() > 1 { p.trim_end_matches('/').to_string() } else { p };
                    if t.skip.iter().any(|s| fnmatch(&p, s)) {
                        skipped.push((format!("{}: {p}", t.id), "skip に一致".into()));
                    } else if !host::hpath(&p).is_dir() {
                        log::info!("-- {}: {p} がない (スキップ)", t.id);
                        skipped.push((format!("{}: {p}", t.id), "パスがない".into()));
                    } else {
                        kept.push(p);
                    }
                }
                if multi {
                    // path_glob は 1 ディレクトリ = 1 単位
                    for p in kept {
                        let mut u = mk(format!("{}:{}", t.id, safe_name(p.trim_start_matches('/'))));
                        u.roots = vec![p];
                        units.push(u);
                    }
                } else if !kept.is_empty() {
                    let mut u = mk(t.id.clone());
                    u.roots = kept;
                    units.push(u);
                }
            }
            "tls" => {
                let mut u = mk(t.id.clone());
                u.endpoints = t.endpoints.iter().filter_map(|e| tls::parse_endpoint(e).ok()).collect();
                units.push(u);
            }
            "tls-listening" => {
                let mut eps: Vec<(String, u16)> = host::listening_tcp()
                    .into_iter()
                    .filter(|(_, p)| (t.ports.is_empty() || t.ports.contains(p)) && !t.skip_ports.contains(p))
                    .collect();
                eps.dedup();
                let mut u = mk(t.id.clone());
                u.digest = eps.iter().map(|(h, p)| tls::endpoint_name(h, *p)).collect::<Vec<_>>().join(",");
                u.endpoints = eps;
                units.push(u);
            }
            _ => units.push(mk(t.id.clone())),
        }
    }
    (units, failed)
}

#[derive(Debug, Clone, Default)]
pub struct UnitState {
    pub last_scan_ts: Option<f64>,
    pub assets_path: Option<String>,
    pub digest: Option<String>,
}

/// 作り直しが必要な単位を、期限切れの長いものから並べて返す
pub fn due<'a>(units: &'a [Unit], state: &HashMap<String, UnitState>, now: f64, force: bool) -> Vec<&'a Unit> {
    let mut scored: Vec<(f64, &Unit)> = vec![];
    for u in units {
        let st = state.get(&u.id).cloned().unwrap_or_default();
        let last = st.last_scan_ts.unwrap_or(0.0);
        let missing = st.assets_path.as_deref().is_none_or(|p| !std::path::Path::new(p).exists());
        if force || last == 0.0 || missing || (!u.digest.is_empty() && st.digest.as_deref() != Some(&u.digest)) {
            scored.push((f64::INFINITY, u));
            continue;
        }
        // 毎日同じ時刻に動かすので、周期の 1 時間手前を過ぎていれば対象にする
        let over = now - last - (u.every as f64 - 3600.0);
        if over >= 0.0 {
            scored.push((over, u));
        }
    }
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap());
    scored.into_iter().map(|(_, u)| u).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(id: &str, every: i64) -> Unit {
        Unit {
            id: id.into(),
            group: id.into(),
            kind: "libraries".into(),
            roots: vec![],
            endpoints: vec![],
            every,
            digest: String::new(),
            target: Target::default(),
        }
    }

    #[test]
    fn due_order() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let path = f.path().to_string_lossy().to_string();
        let units = vec![unit("a", 86400), unit("b", 7 * 86400), unit("c", 86400)];
        let now = 1_000_000.0;
        let mut st = HashMap::new();
        st.insert(
            "a".into(),
            UnitState { last_scan_ts: Some(now - 86400.0 + 1800.0), assets_path: Some(path.clone()), digest: None },
        );
        st.insert(
            "b".into(),
            UnitState { last_scan_ts: Some(now - 86400.0), assets_path: Some(path.clone()), digest: None },
        );
        // c は未スキャン
        let d: Vec<&str> = due(&units, &st, now, false).iter().map(|u| u.id.as_str()).collect();
        assert_eq!(d, vec!["c", "a"]);
        assert_eq!(due(&units, &st, now, true).len(), 3);
    }
}
