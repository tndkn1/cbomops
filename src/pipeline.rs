//! 日次の流れ: 周期の来た単位のスキャン → 全単位の最新の資産を評価 → 状態 DB と突き合わせ → 通知

use crate::asset::{self, Asset, Quantum, quantum};
use crate::config::{Config, sev_rank};
use crate::notify::{self, PqcSummary, Report, Timing};
use crate::policy::{self, Classifier};
use crate::rules;
use crate::scan::{self, libs};
use crate::store::{Row, Store};
use crate::targets::{self, Unit};
use crate::util::{atomic_write, fmt_duration, iso, local_date, loose_secret_mode, now_ts, parse_duration, safe_name};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

#[derive(Debug, Default, Clone)]
pub struct RunOpts {
    pub only: Vec<String>,
    pub force: bool,
    pub no_scan: bool,
    pub dry_run: bool,
    pub no_notify: bool,
    /// PQC の要約を周期に関係なく載せる
    pub pqc: bool,
}

pub struct Lock(std::fs::File);

impl Drop for Lock {
    /// 閉じるだけでは、起動の途中の子プロセスが引き継いだ fd が残っている間、ロックも残る。明示して外す
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: 開いているファイルの fd
        if unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) } != 0 {
            log::warn!("ロックを外せない: {}", std::io::Error::last_os_error());
        }
    }
}

pub fn lock(cfg: &Config) -> Result<Lock> {
    use std::os::unix::io::AsRawFd;
    let d = cfg.data();
    std::fs::create_dir_all(&d).with_context(|| format!("{} を作れない", d.display()))?;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(d.join(".lock"))?;
    // SAFETY: 開いているファイルの fd
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("別の cbomops が実行中");
    }
    Ok(Lock(f))
}

pub fn open_store(cfg: &Config) -> Result<Store> {
    Store::open(&cfg.data().join("state.db"))
}

pub fn assets_path(cfg: &Config, unit: &str) -> PathBuf {
    cfg.data().join("assets").join(format!("{}.json", safe_name(unit)))
}

pub fn load_assets(path: &str) -> Result<Vec<Asset>> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn matches_only(u: &Unit, only: &[String]) -> bool {
    only.is_empty() || only.iter().any(|o| *o == u.id || *o == u.group || crate::util::fnmatch(&u.id, o))
}

/// 周期の来た単位をスキャンして資産の一覧を保存する
pub fn scan_phase(
    cfg: &Config,
    st: &Store,
    units: &[Unit],
    o: &RunOpts,
    warnings: &mut Vec<String>,
    timings: &mut BTreeMap<String, Timing>,
    skipped: &mut Vec<(String, String)>,
) -> Result<()> {
    let state = st.unit_states()?;
    let now = now_ts();
    let sel: Vec<Unit> = units.iter().filter(|u| matches_only(u, &o.only)).cloned().collect();
    for u in units.iter().filter(|u| !matches_only(u, &o.only)) {
        timings.entry(u.id.clone()).or_default().scan_skip = Some("--only の対象外".into());
    }
    let todo = targets::due(&sel, &state, now, o.force);
    for u in &sel {
        if !todo.iter().any(|t| t.id == u.id) {
            let last = state.get(&u.id).and_then(|s| s.last_scan_ts);
            timings.entry(u.id.clone()).or_default().scan_skip = Some(format!(
                "周期内{}",
                last.map(|t| format!(" (前回 {})", crate::util::local(t as i64, "%m/%d"))).unwrap_or_default()
            ));
        }
    }
    let budget = parse_duration(&cfg.run.scan_budget)? as f64;
    let t_start = now_ts();
    for u in todo {
        if budget > 0.0 && now_ts() - t_start > budget {
            log::warn!("-- {}: scan_budget ({}) を超えたので翌日に回す", u.id, cfg.run.scan_budget);
            timings.entry(u.id.clone()).or_default().scan_skip = Some("予算切れ (翌日に回す)".into());
            skipped.push((u.id.clone(), format!("scan_budget ({}) を超えたため翌日に回す", cfg.run.scan_budget)));
            continue;
        }
        log::info!(">> scan {} ({}: {})", u.id, u.kind, u.source());
        let t0 = now_ts();
        let res = scan::run_unit(cfg, u);
        let t1 = now_ts();
        let tm = timings.entry(u.id.clone()).or_default();
        match res {
            Ok(assets) => {
                let p = assets_path(cfg, &u.id);
                atomic_write(&p, serde_json::to_string_pretty(&assets)?.as_bytes(), 0o600)?;
                st.record_scan(
                    &u.id,
                    t1,
                    "ok",
                    None,
                    t1 - t0,
                    Some(&p.to_string_lossy()),
                    Some(assets.len()),
                    Some(&u.digest),
                )?;
                log::info!("<< {}: 資産 {} 件 ({})", u.id, assets.len(), fmt_duration(t1 - t0));
                tm.scan = Some((t0, t1, true));
                tm.assets = Some(assets.len());
            }
            Err(e) => {
                // 失敗したら資産の一覧を置き換えない (前回の資産で評価するので、検出を解消扱いにしない)
                let timeout = e.downcast_ref::<scan::Timeout>().is_some();
                let incomplete = e.downcast_ref::<scan::Incomplete>().is_some();
                let status = if timeout {
                    "timeout"
                } else if incomplete {
                    "incomplete"
                } else {
                    "error"
                };
                let msg = format!("{e:#}");
                st.record_scan(&u.id, t1, status, Some(&msg), t1 - t0, None, None, None)?;
                log::warn!("<< {}: {msg}", u.id);
                warnings.push(if incomplete {
                    format!("{}: スキャンが不完全 ({msg})。前回の資産で評価し、解消の判定は保留した", u.id)
                } else {
                    format!("{}: スキャン失敗 ({msg})。前回の資産で評価した", u.id)
                });
                tm.scan = Some((t0, t1, false));
            }
        }
    }
    Ok(())
}

pub struct EvalOut {
    pub new: Vec<String>,
    pub resolved: Vec<String>,
    pub assets: Vec<(String, Vec<Asset>)>,
    pub expired_accepts: Vec<String>,
}

/// 全単位の最新の資産を評価し、状態 DB を更新する
pub fn eval_phase(
    cfg: &Config,
    st: &Store,
    units: &[Unit],
    o: &RunOpts,
    warnings: &mut Vec<String>,
) -> Result<EvalOut> {
    let now = now_ts() as i64;
    let today = local_date(now);
    let today_d = chrono::Local::now().date_naive();
    let mut cl = Classifier::new(cfg, today_d);
    let rows = st.units()?;
    let mut out = EvalOut { new: vec![], resolved: vec![], assets: vec![], expired_accepts: vec![] };
    let stale_factor = cfg.run.stale_factor;
    for u in units {
        let Some(r) = rows.get(&u.id) else { continue };
        let Some(p) = r.assets_path.as_deref().filter(|p| std::path::Path::new(p).exists()) else {
            // スキャンの失敗は scan_phase で警告済み。--only で外したものは警告しない
            if r.last_scan_status.is_none() && o.only.is_empty() && !o.no_scan {
                warnings.push(format!("{}: 資産の一覧がない (まだスキャンしていない)", u.id));
            }
            continue;
        };
        let assets = match load_assets(p) {
            Ok(a) => a,
            Err(e) => {
                warnings.push(format!("{}: 資産の一覧を読めない ({e})", u.id));
                continue;
            }
        };
        if let Some(t) = r.last_scan_ts
            && stale_factor > 0.0
            && u.every > 0
            && (now as f64 - t) > u.every as f64 * stale_factor
        {
            warnings.push(format!(
                "{}: 資産の一覧が古い (最終スキャン {}、周期 {})",
                u.id,
                crate::util::local(t as i64, "%Y-%m-%d"),
                fmt_duration(u.every as f64)
            ));
        }
        for a in &assets {
            if a.kind == asset::TLS
                && u.kind == "tls"
                && let Some(e) = &a.error
            {
                warnings.push(format!("{}: {} {e}", u.id, a.name));
            }
        }
        let fs = rules::evaluate(&u.id, &assets, &cfg.rules, now);
        let by_id: HashMap<&str, &Asset> = assets.iter().map(|a| (a.id.as_str(), a)).collect();
        let (n, res) = st.sync_unit(&u.id, &fs, &today)?;
        for f in &fs {
            let class = cl.classify(f, by_id.get(f.asset_id.as_str()).copied());
            let el = policy::eligible(f, &cfg.notify.policy, &cfg.notify.pqc.mode);
            st.set_class(&f.key, &class, el)?;
        }
        out.new.extend(n);
        out.resolved.extend(res);
        out.assets.push((u.id.clone(), assets));
    }
    // 設定から外した単位の検出は解消扱い
    let ids: Vec<String> = units.iter().map(|u| u.id.clone()).collect();
    st.mark_config_units(&ids)?;
    for (id, _) in rows.iter().filter(|(id, _)| !ids.contains(id)) {
        let ks = st.resolve_unit(id, &today)?;
        if !ks.is_empty() {
            log::info!("-- {id}: 設定から外れたので {} 件を解消扱いにした", ks.len());
        }
        out.resolved.extend(ks);
    }
    out.expired_accepts = cl.expired_accepts;
    Ok(out)
}

pub fn pqc_summary(cfg: &Config, st: &Store, assets: &[(String, Vec<Asset>)]) -> Result<PqcSummary> {
    let mut p = PqcSummary::default();
    let mut libs_seen = std::collections::BTreeSet::new();
    for (_, list) in assets {
        for a in list {
            match a.kind.as_str() {
                asset::TLS if a.error.is_none() => {
                    if a.untested.iter().any(|u| u.starts_with("耐量子")) {
                        p.tls_untested += 1;
                    } else {
                        p.tls.1 += 1;
                        if !a.pq_groups.is_empty() {
                            p.tls.0 += 1;
                        }
                    }
                }
                asset::LIB => {
                    let (Some(f), Some(v)) = (a.family.as_deref(), a.version.as_deref()) else { continue };
                    let up = libs::upstream(v);
                    let s = match f {
                        "openssl" if libs::version_lt(&up, &[3, 5]) => {
                            format!("OpenSSL {up}: ML-KEM / ML-DSA に非対応 (3.5 から)")
                        }
                        "openssl" => format!("OpenSSL {up}: ML-KEM / ML-DSA に対応"),
                        "openssh" if libs::version_lt(&up, &[9, 0]) => format!("OpenSSH {up}: 耐量子の鍵交換に非対応"),
                        "openssh" if libs::version_lt(&up, &[9, 9]) => {
                            format!("OpenSSH {up}: sntrup761x25519 のみ (mlkem768x25519 は 9.9 から)")
                        }
                        "openssh" => format!("OpenSSH {up}: mlkem768x25519 に対応"),
                        "liboqs" => format!("liboqs {up}"),
                        _ => continue,
                    };
                    libs_seen.insert(s);
                }
                asset::CERT | asset::PRIVKEY | asset::PUBKEY
                    if a.algorithm.as_deref().map(quantum) == Some(Quantum::Safe) =>
                {
                    p.safe_keys += 1;
                }
                _ => {}
            }
        }
    }
    p.libs = libs_seen.into_iter().collect();
    let open = st.query("WHERE state='open' AND category='pqc' AND class LIKE 'active%'", &[])?;
    for r in &open {
        if r.f.rule == "PQC-VULNERABLE-KEY" {
            let k = match r.f.asset_kind.as_str() {
                asset::CERT => "証明書",
                asset::PRIVKEY => "秘密鍵",
                _ => "公開鍵",
            };
            *p.vulnerable.entry(k.into()).or_default() += 1;
        }
    }
    let mut top: Vec<Row> = open.into_iter().filter(|r| sev_rank(&r.f.severity) <= sev_rank("MEDIUM")).collect();
    top.sort_by_key(|r| policy::sort_key(&r.f));
    p.top_total = top.len();
    top.truncate(cfg.notify.pqc.max_items);
    p.top = top;
    Ok(p)
}

fn cleanup(cfg: &Config) {
    let now = std::time::SystemTime::now();
    for (dir, days) in [("results", cfg.retention.results_days), ("logs", cfg.retention.logs_days)] {
        if days <= 0 {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(cfg.data().join(dir)) else { continue };
        for e in rd.flatten() {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|d| d.as_secs() as i64 > days * 86400);
            if old {
                let p = e.path();
                let _ = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
            }
        }
    }
}

/// 日次の本体。終了コードを返す
pub fn run(cfg: &Config, o: &RunOpts) -> Result<i32> {
    let _lk = lock(cfg)?;
    let started = now_ts() as i64;
    crate::util::log_to_file(&cfg.data().join("logs").join(format!("run-{}.log", local_date(started))));
    crate::host::lower_priority(cfg.resources.nice, &cfg.resources.ionice_class);
    log::info!("cbomops {} run 開始 (host_root {})", env!("CARGO_PKG_VERSION"), crate::host::root());
    let st = open_store(cfg)?;
    let rid = st.start_run(&iso(started))?;
    let res = run_inner(cfg, &st, o);
    let fin = iso(now_ts() as i64);
    match &res {
        Ok((code, summary)) => {
            let result = match *code {
                notify::exit::OK => "ok",
                notify::exit::SCAN_FAILED => "scan-failed",
                _ => "notify-failed",
            };
            st.finish_run(rid, &fin, result, summary)?;
        }
        Err(e) => {
            st.finish_run(rid, &fin, "failed", &serde_json::json!({"error": format!("{e:#}")}))?;
            // 失敗も通知する (翌日まで気づかないのを防ぐ)
            let rp = Report {
                host: cfg.host_label(),
                date: local_date(started),
                failed: Some(format!("{e:#}")),
                ..Default::default()
            };
            if !o.no_notify {
                for n in notify::enabled(cfg) {
                    if let Err(e2) = n.send(&rp, o.dry_run) {
                        log::error!("{}: 失敗の通知も送れない: {e2:#}", n.name());
                    }
                }
            }
        }
    }
    cleanup(cfg);
    res.map(|(c, _)| c)
}

fn run_inner(cfg: &Config, st: &Store, o: &RunOpts) -> Result<(i32, serde_json::Value)> {
    let mut warnings = vec![];
    if let Some(m) = loose_secret_mode(&cfg.secrets_file) {
        warnings.push(format!("{} を持ち主以外も読める (mode {m:03o})。chmod 600 にする", cfg.secrets_file));
    }
    let mut skipped = vec![];
    let mut timings: BTreeMap<String, Timing> = BTreeMap::new();
    let (units, _failed) = targets::expand(cfg, &mut skipped);
    for u in &units {
        st.upsert_unit(u)?;
        timings.insert(u.id.clone(), Timing { unit: u.id.clone(), ..Default::default() });
    }
    if !o.no_scan {
        scan_phase(cfg, st, &units, o, &mut warnings, &mut timings, &mut skipped)?;
    } else {
        for t in timings.values_mut() {
            t.scan_skip = Some("--no-scan".into());
        }
    }
    let ev = eval_phase(cfg, st, &units, o, &mut warnings)?;
    for t in timings.values_mut() {
        if t.assets.is_none() {
            t.assets = ev.assets.iter().find(|(u, _)| *u == t.unit).map(|(_, a)| a.len());
        }
    }
    for k in &ev.expired_accepts {
        warnings.push(format!("受容の期限切れ (通知の対象に戻した): {k}"));
    }
    let now = now_ts() as i64;
    let today = local_date(now);

    // CBOM と今日の検出を保存
    let host = cfg.host_label();
    let bom = crate::cbom::build(&host, &ev.assets, now);
    atomic_write(
        &cfg.data().join("cbom").join("latest.cdx.json"),
        serde_json::to_string_pretty(&bom)?.as_bytes(),
        0o640,
    )?;
    let open_rows = st.query("WHERE state='open' ORDER BY unit, key", &[])?;
    let dump: Vec<serde_json::Value> = open_rows
        .iter()
        .map(|r| serde_json::json!({"finding": r.f, "class": r.class, "eligible": r.eligible, "first_seen": r.first_seen}))
        .collect();
    let rd = cfg.data().join("results").join(&today);
    atomic_write(&rd.join("findings.json"), serde_json::to_string_pretty(&dump)?.as_bytes(), 0o640)?;
    atomic_write(&rd.join("cbom.cdx.json"), serde_json::to_string(&bom)?.as_bytes(), 0o640)?;

    // 通知の内容
    let pol = &cfg.notify.policy;
    let mut items: Vec<(Row, String)> = open_rows
        .iter()
        .filter_map(|r| policy::should_notify(r, pol, now).map(|k| (r.clone(), k.to_string())))
        .collect();
    items.sort_by_key(|(r, _)| policy::sort_key(&r.f));
    // 解消の通知は今回解消したものだけでなく、前回までに送れなかったもの (--dry-run / --no-notify / 送信の失敗) も送る
    let resolved = if pol.report_resolved { st.pending_resolved()? } else { vec![] };
    let mut open_counts = BTreeMap::new();
    for r in open_rows.iter().filter(|r| r.eligible && r.class.starts_with("active")) {
        *open_counts.entry(r.f.severity.clone()).or_insert(0) += 1;
    }
    let pqc_due = match cfg.notify.pqc.mode.as_str() {
        "summary" => {
            let every = parse_duration(&cfg.notify.pqc.every)?;
            let last = st.get_meta("pqc_last_report").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            o.pqc || every == 0 || now - last >= every - 3600
        }
        _ => false,
    };
    let pqc = if pqc_due { Some(pqc_summary(cfg, st, &ev.assets)?) } else { None };
    // ニュースは送り先があるときだけ取る (取得・翻訳の失敗は通知を止めない)
    let news = if !o.no_notify && cfg.notify.news.enabled && !notify::enabled(cfg).is_empty() {
        crate::news::gather(&cfg.notify.news, &st.news_seen()?, now)
    } else {
        vec![]
    };
    let rp = Report {
        host: host.clone(),
        date: today.clone(),
        items,
        resolved,
        open_counts,
        warnings: if pol.notify_warnings { warnings.clone() } else { vec![] },
        skipped: if pol.report_skipped { skipped.clone() } else { vec![] },
        // 設定の順に並べる
        timings: if pol.report_timings {
            units.iter().filter_map(|u| timings.get(&u.id).cloned()).collect()
        } else {
            vec![]
        },
        failed: None,
        pqc,
        news,
    };
    for w in &warnings {
        log::warn!("{w}");
    }
    // 今回スキャンして失敗した単位 (前回の資産で評価した)
    let scan_failed = timings.values().filter(|t| matches!(t.scan, Some((_, _, false)))).count();
    let summary = serde_json::json!({
        "units": units.len(),
        "assets": ev.assets.iter().map(|(_, a)| a.len()).sum::<usize>(),
        "new": ev.new.len(),
        "resolved": ev.resolved.len(),
        "notify": rp.items.len(),
        "warnings": warnings.len(),
        "scan_failed": scan_failed,
    });
    log::info!(
        "評価: 資産 {} / 新規 {} / 解消 {} / 通知対象 {}",
        summary["assets"],
        summary["new"],
        summary["resolved"],
        summary["notify"]
    );
    let mut code = if scan_failed > 0 { notify::exit::SCAN_FAILED } else { notify::exit::OK };
    if o.no_notify {
        log::info!("--no-notify: 通知しない");
    } else if rp.is_empty() && pol.quiet_when_empty {
        log::info!("通知する内容がない (quiet_when_empty)");
    } else {
        for n in notify::enabled(cfg) {
            match n.send(&rp, o.dry_run) {
                Ok(()) if !o.dry_run => {
                    let keys: Vec<String> = rp.items.iter().map(|(r, _)| r.f.key.clone()).collect();
                    st.mark_notified(&keys, &iso(now))?;
                    let rkeys: Vec<String> = rp.resolved.iter().map(|r| r.f.key.clone()).collect();
                    st.mark_resolved_notified(&rkeys, &iso(now))?;
                    if rp.pqc.is_some() {
                        st.set_meta("pqc_last_report", &now.to_string())?;
                    }
                    st.mark_news(&rp.news, now)?;
                    log::info!("{}: {} 件を通知した", n.name(), keys.len());
                }
                Ok(()) => {}
                Err(e) => {
                    log::error!("{}: 通知に失敗 (次回また送る): {e:#}", n.name());
                    code = notify::exit::NOTIFY_FAILED;
                }
            }
        }
    }
    Ok((code, summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 並行して外部のコマンドを起動すると、fork から exec までの間、子がロックの fd を持つ。
    /// その間に手放しても、すぐ取り直せること (同じ open file description を複製して再現する)
    #[test]
    fn lock_is_released_even_if_fd_was_inherited() {
        let d = tempfile::tempdir().unwrap();
        let cfg = Config { data_dir: d.path().to_string_lossy().into(), ..Default::default() };
        let held = lock(&cfg).unwrap();
        let _inherited = held.0.try_clone().unwrap();
        assert!(lock(&cfg).is_err(), "持っている間は取れない");
        drop(held);
        assert!(lock(&cfg).is_ok(), "手放したのに取れない");
    }
}
