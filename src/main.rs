//! cbomops コマンド

use anyhow::{Context, Result};
use cbomops::config::{self, Config, sev_rank};
use cbomops::notify::{self, Report};
use cbomops::pipeline::{self, RunOpts};
use cbomops::util::{fmt_duration, load_env_file, local, now_ts, setup_logging};
use cbomops::{host, policy, targets};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "cbomops",
    version,
    about = "ホストの暗号資産 (CBOM) を集め、期限切れ・弱い暗号・PQC 移行の対象を毎日通知する"
)]
struct Cli {
    /// 設定ファイル (既定: $CBOMOPS_CONFIG、/etc/cbomops/config.yaml)
    #[arg(short, long, global = true)]
    config: Option<String>,
    /// data_dir を上書きする
    #[arg(long, global = true)]
    data_dir: Option<String>,
    /// 詳細ログ
    #[arg(short, long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 周期の来た単位をスキャンし、全単位を評価して通知する (日次の本体)
    Run {
        /// 対象を絞る (単位 id か target id。glob 可。カンマ区切り)
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// 周期に関係なくスキャンする
        #[arg(long)]
        force: bool,
        /// スキャンせず、前回の資産で評価だけする
        #[arg(long)]
        no_scan: bool,
        /// 通知を送らず内容を表示する (通知済みにもしない)
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_notify: bool,
        /// PQC の要約を周期に関係なく載せる
        #[arg(long)]
        pqc: bool,
    },
    /// 単位ごとの最終スキャン・所要時間・資産の数と、未解消の件数、直近の実行
    Status,
    /// 設定から展開した単位と、次回スキャンするか
    Targets {
        #[arg(short = 'V', long = "verbose-targets")]
        detail: bool,
    },
    /// 検出の一覧 (既定: 通知条件を満たす未解消のもの)
    Findings {
        /// ノイズ・受容・通知条件外を含む未解消のすべて
        #[arg(long)]
        all: bool,
        #[arg(long)]
        unit: Option<String>,
        /// expiry / weak / pqc
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 暗号資産の一覧 (最新のスキャン結果)
    Assets {
        #[arg(long)]
        unit: Option<String>,
        /// certificate / private-key / public-key / tls-endpoint / library / config ...
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 最新の資産から CycloneDX 1.6 の CBOM を出力する
    Cbom {
        #[arg(long)]
        unit: Option<String>,
        /// 出力先 (既定: 標準出力)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// テスト通知を送る
    TestNotify {
        #[arg(long)]
        dry_run: bool,
    },
    /// 1 回だけ調べて結果を表示する (状態 DB は使わない)。例: cbomops probe tls example.com:443
    Probe {
        /// files / tls / libraries / config
        kind: String,
        /// files ならパス、tls なら host:port
        args: Vec<String>,
    },
}

fn load_cfg(c: &Cli) -> Result<Config> {
    let path = config::find_config(c.config.as_deref());
    let mut cfg = config::load(path.as_deref())?;
    if let Some(d) = &c.data_dir {
        cfg.data_dir = d.clone();
    }
    host::set_root(&cfg.host_root);
    if !cfg.secrets_file.is_empty() {
        load_env_file(&cfg.secrets_file);
    }
    Ok(cfg)
}

fn main() {
    let cli = Cli::parse();
    setup_logging(cli.verbose);
    let code = match real_main(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cbomops: {e:#}");
            2
        }
    };
    std::process::exit(code);
}

fn real_main(cli: &Cli) -> Result<i32> {
    let cfg = load_cfg(cli)?;
    match &cli.cmd {
        Cmd::Run { only, force, no_scan, dry_run, no_notify, pqc } => pipeline::run(
            &cfg,
            &RunOpts {
                only: only.clone(),
                force: *force,
                no_scan: *no_scan,
                dry_run: *dry_run,
                no_notify: *no_notify,
                pqc: *pqc,
            },
        ),
        Cmd::Status => status(&cfg),
        Cmd::Targets { detail } => show_targets(&cfg, *detail),
        Cmd::Findings { all, unit, category, json } => {
            findings(&cfg, *all, unit.as_deref(), category.as_deref(), *json)
        }
        Cmd::Assets { unit, kind, json } => assets(&cfg, unit.as_deref(), kind.as_deref(), *json),
        Cmd::Cbom { unit, output } => cbom(&cfg, unit.as_deref(), output.as_deref()),
        Cmd::TestNotify { dry_run } => {
            let rp = Report {
                host: cfg.host_label(),
                date: local(now_ts() as i64, "%Y-%m-%d"),
                warnings: vec!["cbomops のテスト通知 (この通知に対応は不要)".into()],
                ..Default::default()
            };
            let ns = notify::enabled(&cfg);
            if ns.is_empty() {
                anyhow::bail!("有効な通知先がない (notify.slack.enabled)");
            }
            for n in ns {
                n.send(&rp, *dry_run)?;
                if !dry_run {
                    println!("{}: 送信した", n.name());
                }
            }
            Ok(0)
        }
        Cmd::Probe { kind, args } => probe(&cfg, kind, args),
    }
}

fn status(cfg: &Config) -> Result<i32> {
    let st = pipeline::open_store(cfg)?;
    let units = st.units()?;
    let mut ids: Vec<&String> = units.keys().collect();
    ids.sort();
    println!("{:<32} {:<14} {:<16} {:>8} {:>7} {:>6}  STATUS", "UNIT", "TYPE", "LAST SCAN", "SEC", "ASSETS", "OPEN");
    for id in ids {
        let u = &units[id];
        if !u.seen_in_config {
            continue;
        }
        let open = st.query("WHERE unit=? AND state='open' AND eligible=1 AND class LIKE 'active%'", &[id])?.len();
        println!(
            "{:<32} {:<14} {:<16} {:>8} {:>7} {:>6}  {}{}",
            id,
            u.kind,
            u.last_scan_ts.map(|t| local(t as i64, "%Y-%m-%d %H:%M")).unwrap_or_else(|| "-".into()),
            u.last_scan_sec.map(fmt_duration).unwrap_or_else(|| "-".into()),
            u.asset_count.map(|c| c.to_string()).unwrap_or_else(|| "-".into()),
            open,
            u.last_scan_status.as_deref().unwrap_or("-"),
            u.last_scan_error
                .as_deref()
                .filter(|_| u.last_scan_status.as_deref() != Some("ok"))
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        );
    }
    println!("\n直近の実行:");
    for (s, f, r, sum) in st.recent_runs(5)? {
        println!("  {s} 〜 {}  {r}  {sum}", f.unwrap_or_else(|| "-".into()));
    }
    Ok(0)
}

fn show_targets(cfg: &Config, detail: bool) -> Result<i32> {
    let mut skipped = vec![];
    let (units, _) = targets::expand(cfg, &mut skipped);
    let st = pipeline::open_store(cfg).ok();
    let state = st.as_ref().map(|s| s.unit_states()).transpose()?.unwrap_or_default();
    let due: Vec<String> = targets::due(&units, &state, now_ts(), false).iter().map(|u| u.id.clone()).collect();
    for u in &units {
        println!(
            "{:<32} {:<14} every {:<5} {}  {}",
            u.id,
            u.kind,
            fmt_duration(u.every as f64),
            if due.contains(&u.id) { "次回スキャン" } else { "周期内      " },
            u.source()
        );
        if detail {
            if !u.target.exclude.is_empty() {
                println!("    exclude: {}", u.target.exclude.join(" "));
            }
            for (h, p) in u.endpoints.iter().take(50) {
                println!("    {}", cbomops::scan::tls::endpoint_name(h, *p));
            }
        }
    }
    for (n, why) in skipped {
        println!("{n:<32} (対象外: {why})");
    }
    Ok(0)
}

fn findings(cfg: &Config, all: bool, unit: Option<&str>, cat: Option<&str>, json: bool) -> Result<i32> {
    let st = pipeline::open_store(cfg)?;
    let mut rows = st.query("WHERE state='open'", &[])?;
    rows.retain(|r| {
        (all || (r.eligible && r.class.starts_with("active")))
            && unit.is_none_or(|u| cbomops::util::fnmatch(&r.f.unit, u))
            && cat.is_none_or(|c| r.f.category == c)
    });
    rows.sort_by_key(|r| policy::sort_key(&r.f));
    if json {
        let v: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({"finding": r.f, "class": r.class, "eligible": r.eligible,
                                   "first_seen": r.first_seen, "last_notified": r.last_notified})
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(0);
    }
    for r in &rows {
        println!(
            "{:<8} {:<6} {:<20} {:<28} {}  [{}{}]\n         {} {}",
            r.f.severity,
            r.f.category,
            r.f.rule,
            r.f.asset_name.chars().take(28).collect::<String>(),
            r.f.detail,
            r.f.unit,
            if r.class != "active" { format!(" {}", r.class) } else { String::new() },
            r.f.location,
            if r.first_seen.is_empty() { String::new() } else { format!("(初出 {})", r.first_seen) }
        );
    }
    let mut by: std::collections::BTreeMap<usize, (String, usize)> = Default::default();
    for r in &rows {
        by.entry(sev_rank(&r.f.severity)).or_insert((r.f.severity.clone(), 0)).1 += 1;
    }
    let s: Vec<String> = by.values().map(|(s, n)| format!("{s} {n}")).collect();
    println!("\n{} 件{}", rows.len(), if s.is_empty() { String::new() } else { format!(" ({})", s.join(" / ")) });
    Ok(0)
}

fn latest_assets(cfg: &Config, unit: Option<&str>) -> Result<Vec<(String, Vec<cbomops::asset::Asset>)>> {
    let st = pipeline::open_store(cfg)?;
    let mut units: Vec<_> = st.units()?.into_values().filter(|u| u.seen_in_config).collect();
    units.sort_by(|a, b| a.id.cmp(&b.id));
    let mut out = vec![];
    for u in units {
        if unit.is_some_and(|x| !cbomops::util::fnmatch(&u.id, x)) {
            continue;
        }
        if let Some(p) = u.assets_path.as_deref()
            && let Ok(a) = pipeline::load_assets(p)
        {
            out.push((u.id.clone(), a));
        }
    }
    Ok(out)
}

fn assets(cfg: &Config, unit: Option<&str>, kind: Option<&str>, json: bool) -> Result<i32> {
    let mut list = latest_assets(cfg, unit)?;
    for (_, a) in &mut list {
        a.retain(|x| kind.is_none_or(|k| x.kind == k));
    }
    if kind.is_some() {
        list.retain(|(_, a)| !a.is_empty());
    }
    if json {
        let v: Vec<serde_json::Value> = list.iter().map(|(u, a)| serde_json::json!({"unit": u, "assets": a})).collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(0);
    }
    print_assets(&list, now_ts() as i64);
    Ok(0)
}

fn print_assets(list: &[(String, Vec<cbomops::asset::Asset>)], now: i64) {
    use cbomops::asset as A;
    for (u, a) in list {
        println!("== {u} ({} 件)", a.len());
        for x in a {
            let desc = match x.kind.as_str() {
                A::CERT => format!(
                    "{} / {}{}{}",
                    x.key_desc(),
                    x.signature_algorithm.as_deref().unwrap_or("?"),
                    x.days_left(now).map(|d| format!(" / 残り {d} 日")).unwrap_or_default(),
                    if x.is_ca { " / CA" } else { "" }
                ),
                A::TLS => format!(
                    "{} / {} / {}{}",
                    x.protocols.join(","),
                    x.negotiated_cipher.as_deref().unwrap_or("?"),
                    x.negotiated_group.as_deref().unwrap_or("?"),
                    if x.pq_groups.is_empty() { String::new() } else { format!(" / PQ: {}", x.pq_groups.join(",")) }
                ),
                A::LIB => format!("{} {}", x.family.as_deref().unwrap_or(""), x.version.as_deref().unwrap_or("")),
                A::CONF => x.value.clone().unwrap_or_default(),
                _ => format!(
                    "{}{}",
                    x.key_desc(),
                    match x.encrypted {
                        Some(true) => " / 暗号化",
                        _ => "",
                    }
                ),
            };
            println!(
                "  {:<14} {:<30} {}{}\n                 {}",
                x.kind,
                x.name.chars().take(30).collect::<String>(),
                desc,
                x.error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default(),
                x.location
            );
        }
    }
}

fn cbom(cfg: &Config, unit: Option<&str>, output: Option<&str>) -> Result<i32> {
    let list = latest_assets(cfg, unit)?;
    let bom = cbomops::cbom::build(&cfg.host_label(), &list, now_ts() as i64);
    let s = serde_json::to_string_pretty(&bom)?;
    match output {
        Some(p) => std::fs::write(p, s).with_context(|| format!("{p} に書けない"))?,
        None => println!("{s}"),
    }
    Ok(0)
}

fn probe(cfg: &Config, kind: &str, args: &[String]) -> Result<i32> {
    use cbomops::config::{OneOrMany, Target};
    let is_tls = kind == "tls";
    let paths: Vec<String> = if kind == "files" {
        args.iter()
            .map(|a| std::fs::canonicalize(a).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| a.clone()))
            .collect()
    } else {
        vec![]
    };
    let t = Target {
        id: "probe".into(),
        kind: kind.into(),
        path: OneOrMany::Many(paths),
        endpoints: if is_tls { args.to_vec() } else { vec![] },
        kinds: if kind == "config" { args.to_vec() } else { vec![] },
        max_runtime: "0".into(),
        ..Default::default()
    };
    let mut c = cfg.clone();
    c.targets = vec![t];
    config::validate(&c)?;
    let mut sk = vec![];
    let (units, _) = targets::expand(&c, &mut sk);
    for (n, why) in sk {
        eprintln!("{n}: {why}");
    }
    let now = now_ts() as i64;
    for u in units {
        let a = cbomops::scan::run_unit(&c, &u)?;
        print_assets(&[(u.id.clone(), a.clone())], now);
        let fs = cbomops::rules::evaluate(&u.id, &a, &c.rules, now);
        if !fs.is_empty() {
            println!("\n検出:");
        }
        for f in fs {
            println!("  {:<8} {:<6} {:<20} {}  {}", f.severity, f.category, f.rule, f.detail, f.location);
        }
    }
    Ok(0)
}
