//! 状態 DB (sqlite)。検出の初出・最終確認・通知日時・解消日時と、単位ごとのスキャン状態を持つ。

use crate::rules::Finding;
use crate::targets::UnitState;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::path::Path;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS findings (
  key TEXT PRIMARY KEY,          -- unit|rule|asset_id
  unit TEXT NOT NULL,
  rule TEXT NOT NULL,
  category TEXT NOT NULL,        -- expiry | weak | pqc
  severity TEXT NOT NULL,
  asset_kind TEXT,
  asset_id TEXT,
  asset_name TEXT,
  location TEXT,
  detail TEXT,
  fix TEXT,
  expires TEXT,
  days_left INTEGER,
  class TEXT,                    -- active | noise:<理由> | suppressed:<理由>
  eligible INTEGER DEFAULT 0,    -- 通知条件を満たすか (最新の評価)
  state TEXT NOT NULL,           -- open | resolved
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  resolved_at TEXT,
  last_notified TEXT,
  resolved_notified TEXT         -- 解消を通知した日時。解消したが未送信なら NULL (次回また送る)
);
CREATE INDEX IF NOT EXISTS findings_unit ON findings(unit, state);
CREATE TABLE IF NOT EXISTS units (
  id TEXT PRIMARY KEY,
  grp TEXT,
  type TEXT,
  source TEXT,
  every INTEGER,
  assets_path TEXT,
  digest TEXT,
  asset_count INTEGER,
  last_scan_ts REAL,
  last_scan_status TEXT,
  last_scan_error TEXT,
  last_scan_sec REAL,
  seen_in_config INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started TEXT,
  finished TEXT,
  result TEXT,
  summary TEXT
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS news (
  link TEXT PRIMARY KEY,         -- 通知したニュースの記事の URL
  title TEXT,
  notified_at INTEGER NOT NULL   -- UNIX 時刻
);
"#;

#[derive(Debug, Clone, Default)]
pub struct Row {
    pub f: Finding,
    pub class: String,
    pub eligible: bool,
    pub state: String,
    pub first_seen: String,
    pub last_seen: String,
    pub resolved_at: Option<String>,
    pub last_notified: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UnitRow {
    pub id: String,
    pub grp: String,
    pub kind: String,
    pub source: String,
    pub every: i64,
    pub assets_path: Option<String>,
    pub digest: Option<String>,
    pub asset_count: Option<i64>,
    pub last_scan_ts: Option<f64>,
    pub last_scan_status: Option<String>,
    pub last_scan_error: Option<String>,
    pub last_scan_sec: Option<f64>,
    pub seen_in_config: bool,
}

pub type RunRow = (String, Option<String>, String, String);

pub struct Store {
    pub db: Connection,
}

const COLS: &str = "key, unit, rule, category, severity, asset_kind, asset_id, asset_name, location, detail, fix, \
                    expires, days_left, class, eligible, state, first_seen, last_seen, resolved_at, last_notified";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok(Row {
        f: Finding {
            key: r.get(0)?,
            unit: r.get(1)?,
            rule: r.get(2)?,
            category: r.get(3)?,
            severity: r.get(4)?,
            asset_kind: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            asset_id: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            asset_name: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
            location: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
            detail: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            fix: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
            expires: r.get(11)?,
            days_left: r.get(12)?,
        },
        class: r.get::<_, Option<String>>(13)?.unwrap_or_default(),
        eligible: r.get::<_, Option<i64>>(14)?.unwrap_or(0) != 0,
        state: r.get(15)?,
        first_seen: r.get(16)?,
        last_seen: r.get(17)?,
        resolved_at: r.get(18)?,
        last_notified: r.get(19)?,
    })
}

/// 既存の DB に、後から足した列を足す
fn migrate(db: &Connection) -> Result<()> {
    let has = db.prepare("SELECT 1 FROM pragma_table_info('findings') WHERE name='resolved_notified'")?.exists([])?;
    if !has {
        let tx = db.unchecked_transaction()?;
        tx.execute_batch("ALTER TABLE findings ADD COLUMN resolved_notified TEXT")?;
        // 列を足す前に解消したものは、解消を通知したかどうか分からない。まとめて送り直さないよう、送ったものとして扱う
        tx.execute("UPDATE findings SET resolved_notified=COALESCE(resolved_at, '') WHERE state='resolved'", [])?;
        tx.commit()?;
    }
    Ok(())
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        use std::os::unix::fs::PermissionsExt;
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let db = Connection::open(path)?;
        db.execute_batch(SCHEMA)?;
        migrate(&db)?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(Store { db })
    }

    // ---- meta
    pub fn get_meta(&self, k: &str) -> Option<String> {
        self.db.query_row("SELECT v FROM meta WHERE k=?", [k], |r| r.get(0)).optional().ok().flatten()
    }
    pub fn set_meta(&self, k: &str, v: &str) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", [k, v])?;
        Ok(())
    }

    // ---- units
    pub fn units(&self) -> Result<HashMap<String, UnitRow>> {
        let mut st = self.db.prepare(
            "SELECT id, grp, type, source, every, assets_path, digest, asset_count, last_scan_ts, last_scan_status, \
             last_scan_error, last_scan_sec, seen_in_config FROM units",
        )?;
        let it = st.query_map([], |r| {
            Ok(UnitRow {
                id: r.get(0)?,
                grp: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                kind: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                source: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                every: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                assets_path: r.get(5)?,
                digest: r.get(6)?,
                asset_count: r.get(7)?,
                last_scan_ts: r.get(8)?,
                last_scan_status: r.get(9)?,
                last_scan_error: r.get(10)?,
                last_scan_sec: r.get(11)?,
                seen_in_config: r.get::<_, Option<i64>>(12)?.unwrap_or(1) != 0,
            })
        })?;
        Ok(it.flatten().map(|u| (u.id.clone(), u)).collect())
    }

    pub fn unit_states(&self) -> Result<HashMap<String, UnitState>> {
        Ok(self
            .units()?
            .into_iter()
            .map(|(k, u)| (k, UnitState { last_scan_ts: u.last_scan_ts, assets_path: u.assets_path, digest: u.digest }))
            .collect())
    }

    pub fn upsert_unit(&self, u: &crate::targets::Unit) -> Result<()> {
        self.db.execute(
            "INSERT INTO units(id, grp, type, source, every, seen_in_config) VALUES (?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(id) DO UPDATE SET grp=?2, type=?3, source=?4, every=?5, seen_in_config=1",
            params![u.id, u.group, u.kind, u.source(), u.every],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_scan(
        &self,
        id: &str,
        ts: f64,
        status: &str,
        err: Option<&str>,
        sec: f64,
        assets_path: Option<&str>,
        count: Option<usize>,
        digest: Option<&str>,
    ) -> Result<()> {
        self.db.execute(
            "UPDATE units SET last_scan_ts=COALESCE(?2, last_scan_ts), last_scan_status=?3, last_scan_error=?4, last_scan_sec=?5,
             assets_path=COALESCE(?6, assets_path), asset_count=COALESCE(?7, asset_count), digest=COALESCE(?8, digest) WHERE id=?1",
            params![id, (status == "ok").then_some(ts), status, err, sec, assets_path, count.map(|c| c as i64), digest],
        )?;
        Ok(())
    }

    pub fn mark_config_units(&self, ids: &[String]) -> Result<()> {
        self.db.execute("UPDATE units SET seen_in_config=0", [])?;
        for i in ids {
            self.db.execute("UPDATE units SET seen_in_config=1 WHERE id=?", [i])?;
        }
        Ok(())
    }

    // ---- findings
    pub fn get(&self, key: &str) -> Result<Option<Row>> {
        Ok(self.db.query_row(&format!("SELECT {COLS} FROM findings WHERE key=?"), [key], row).optional()?)
    }

    pub fn query(&self, where_: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Row>> {
        let mut st = self.db.prepare(&format!("SELECT {COLS} FROM findings {where_}"))?;
        let it = st.query_map(args, row)?;
        Ok(it.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn open_keys(&self, unit: &str) -> Result<Vec<String>> {
        let mut st = self.db.prepare("SELECT key FROM findings WHERE unit=? AND state='open'")?;
        let it = st.query_map([unit], |r| r.get(0))?;
        Ok(it.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// unit の今回の検出で状態を更新する。(新規 key, 解消 key) を返す。
    /// 一度解消したものが再び出た場合は新規として扱う (first_seen を付け直す)。
    pub fn sync_unit(&self, unit: &str, recs: &[Finding], today: &str) -> Result<(Vec<String>, Vec<String>)> {
        let before = self.open_keys(unit)?;
        let tx = self.db.unchecked_transaction()?;
        let mut new = vec![];
        let mut seen = std::collections::HashSet::new();
        for f in recs {
            seen.insert(f.key.clone());
            let old: Option<String> =
                tx.query_row("SELECT state FROM findings WHERE key=?", [&f.key], |r| r.get(0)).optional()?;
            let vals = params![
                f.key,
                f.unit,
                f.rule,
                f.category,
                f.severity,
                f.asset_kind,
                f.asset_id,
                f.asset_name,
                f.location,
                f.detail,
                f.fix,
                f.expires,
                f.days_left,
                today
            ];
            match old {
                None => {
                    tx.execute(
                        "INSERT INTO findings(key, unit, rule, category, severity, asset_kind, asset_id, asset_name, location,
                         detail, fix, expires, days_left, state, first_seen, last_seen)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'open',?14,?14)",
                        vals,
                    )?;
                    new.push(f.key.clone());
                }
                Some(st) => {
                    let reopened = st != "open";
                    tx.execute(
                        &format!(
                            "UPDATE findings SET unit=?2, rule=?3, category=?4, severity=?5, asset_kind=?6, asset_id=?7,
                             asset_name=?8, location=?9, detail=?10, fix=?11, expires=?12, days_left=?13, state='open',
                             last_seen=?14, resolved_at=NULL{} WHERE key=?1",
                            if reopened { ", first_seen=?14, last_notified=NULL, resolved_notified=NULL" } else { "" }
                        ),
                        vals,
                    )?;
                    if reopened {
                        new.push(f.key.clone());
                    }
                }
            }
        }
        let resolved: Vec<String> = before.into_iter().filter(|k| !seen.contains(k)).collect();
        for k in &resolved {
            tx.execute("UPDATE findings SET state='resolved', resolved_at=? WHERE key=?", [today, k.as_str()])?;
        }
        tx.commit()?;
        Ok((new, resolved))
    }

    pub fn resolve_unit(&self, unit: &str, today: &str) -> Result<Vec<String>> {
        let keys = self.open_keys(unit)?;
        self.db.execute(
            "UPDATE findings SET state='resolved', resolved_at=? WHERE unit=? AND state='open'",
            [today, unit],
        )?;
        Ok(keys)
    }

    pub fn set_class(&self, key: &str, class: &str, eligible: bool) -> Result<()> {
        self.db.execute("UPDATE findings SET class=?, eligible=? WHERE key=?", params![class, eligible as i64, key])?;
        Ok(())
    }

    pub fn mark_notified(&self, keys: &[String], ts: &str) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        for k in keys {
            tx.execute("UPDATE findings SET last_notified=? WHERE key=?", [ts, k.as_str()])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 解消の通知がまだ届いていないもの: 未解消のときに通知したことがあり、解消したが、解消をまだ送れていない
    /// (--dry-run / --no-notify / 送信の失敗のあとも残り、次回また送る)
    pub fn pending_resolved(&self) -> Result<Vec<Row>> {
        self.query(
            "WHERE state='resolved' AND last_notified IS NOT NULL AND resolved_notified IS NULL ORDER BY unit, key",
            &[],
        )
    }

    /// 解消の通知を送れた
    pub fn mark_resolved_notified(&self, keys: &[String], ts: &str) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        for k in keys {
            tx.execute("UPDATE findings SET resolved_notified=? WHERE key=? AND state='resolved'", [ts, k.as_str()])?;
        }
        tx.commit()?;
        Ok(())
    }

    // ---- news
    /// 通知済みのニュースのリンク
    pub fn news_seen(&self) -> Result<std::collections::HashSet<String>> {
        let mut q = self.db.prepare("SELECT link FROM news")?;
        let v = q.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }
    /// 通知したニュースを記録する。news::KEEP_SEEN_SEC より古い記録は消す
    pub fn mark_news(&self, items: &[crate::news::NewsItem], now: i64) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        for i in items {
            tx.execute(
                "INSERT OR REPLACE INTO news(link, title, notified_at) VALUES (?, ?, ?)",
                params![i.link, i.title, now],
            )?;
        }
        tx.execute("DELETE FROM news WHERE notified_at < ?", [now - crate::news::KEEP_SEEN_SEC])?;
        tx.commit()?;
        Ok(())
    }

    // ---- runs
    pub fn start_run(&self, ts: &str) -> Result<i64> {
        self.db.execute("INSERT INTO runs(started, result) VALUES (?, 'running')", [ts])?;
        Ok(self.db.last_insert_rowid())
    }
    pub fn finish_run(&self, id: i64, ts: &str, result: &str, summary: &serde_json::Value) -> Result<()> {
        self.db.execute(
            "UPDATE runs SET finished=?, result=?, summary=? WHERE id=?",
            params![ts, result, summary.to_string(), id],
        )?;
        Ok(())
    }
    /// (開始, 終了, 結果, 要約)
    pub fn recent_runs(&self, n: i64) -> Result<Vec<RunRow>> {
        let mut st = self
            .db
            .prepare("SELECT started, finished, result, COALESCE(summary,'') FROM runs ORDER BY id DESC LIMIT ?")?;
        let it = st.query_map([n], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        Ok(it.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// resolved_notified を足す前の DB: 解消済みのものは、まとめて送り直さないよう送ったものとして扱う
    #[test]
    fn migrates_old_db_without_resending_old_resolutions() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.db");
        {
            let db = Connection::open(&p).unwrap();
            let old = SCHEMA.replace(
                "  last_notified TEXT,\n  resolved_notified TEXT         -- 解消を通知した日時。解消したが未送信なら NULL (次回また送る)\n",
                "  last_notified TEXT\n",
            );
            assert!(!old.contains("resolved_notified"), "古いスキーマを作れていない");
            db.execute_batch(&old).unwrap();
            db.execute(
                "INSERT INTO findings(key, unit, rule, category, severity, state, first_seen, last_seen, resolved_at, last_notified)
                 VALUES ('u|R|old', 'u', 'R', 'expiry', 'HIGH', 'resolved', '2026-01-01', '2026-01-02', '2026-01-03', '2026-01-01'),
                        ('u|R|open', 'u', 'R', 'expiry', 'HIGH', 'open', '2026-01-01', '2026-01-02', NULL, '2026-01-01')",
                [],
            )
            .unwrap();
        }
        let st = Store::open(&p).unwrap();
        assert!(st.pending_resolved().unwrap().is_empty(), "移行前に解消したものは送らない");
        // 移行後に解消したものは送る対象になる
        st.sync_unit("u", &[], "2026-02-01").unwrap();
        let keys: Vec<String> = st.pending_resolved().unwrap().into_iter().map(|r| r.f.key).collect();
        assert_eq!(keys, vec!["u|R|open".to_string()]);
        // 開き直しても (移行済みでも) 壊れない
        drop(st);
        assert_eq!(Store::open(&p).unwrap().pending_resolved().unwrap().len(), 1);
    }

    fn f(unit: &str, rule: &str, id: &str) -> Finding {
        Finding {
            key: format!("{unit}|{rule}|{id}"),
            unit: unit.into(),
            rule: rule.into(),
            category: "weak".into(),
            severity: "HIGH".into(),
            asset_id: id.into(),
            ..Default::default()
        }
    }

    #[test]
    fn news_marks_and_prunes() {
        use crate::news::{KEEP_SEEN_SEC, NewsItem};
        let d = tempfile::tempdir().unwrap();
        let st = Store::open(&d.path().join("s.db")).unwrap();
        let it = |l: &str| NewsItem { link: l.into(), title: l.into(), ..Default::default() };
        let now = 2_000_000_000;
        st.mark_news(&[it("https://e.com/old")], now - KEEP_SEEN_SEC - 10).unwrap();
        st.mark_news(&[it("https://e.com/new"), it("https://e.com/new")], now).unwrap();
        let seen = st.news_seen().unwrap();
        assert!(seen.contains("https://e.com/new"));
        assert!(!seen.contains("https://e.com/old"), "載せる期間を十分に過ぎた記録は消す");
    }

    #[test]
    fn lifecycle() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(&d.path().join("state.db")).unwrap();
        let (n, r) = s.sync_unit("u", &[f("u", "A", "1"), f("u", "B", "2")], "2026-01-01").unwrap();
        assert_eq!((n.len(), r.len()), (2, 0));
        s.mark_notified(&["u|A|1".into()], "2026-01-01T00:00:00+00:00").unwrap();
        let (n, r) = s.sync_unit("u", &[f("u", "A", "1")], "2026-01-02").unwrap();
        assert_eq!((n.len(), r), (0, vec!["u|B|2".to_string()]));
        // 再発は新規 (通知日時も消える)
        let (n, _) = s.sync_unit("u", &[f("u", "A", "1"), f("u", "B", "2")], "2026-01-03").unwrap();
        assert_eq!(n, vec!["u|B|2".to_string()]);
        let b = s.get("u|B|2").unwrap().unwrap();
        assert_eq!(b.first_seen, "2026-01-03");
        assert_eq!(b.last_notified, None);
        assert_eq!(s.get("u|A|1").unwrap().unwrap().first_seen, "2026-01-01");
        assert_eq!(s.resolve_unit("u", "2026-01-04").unwrap().len(), 2);
    }
}
