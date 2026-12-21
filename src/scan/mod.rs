//! 単位ごとのスキャン (暗号資産を集める)

pub mod confs;
pub mod der;
pub mod files;
pub mod libs;
pub mod tls;

use crate::asset::Asset;
use crate::config::Config;
use crate::targets::Unit;
use crate::util::{parse_duration, parse_size};
use anyhow::{Result, bail};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Timeout;
impl std::fmt::Display for Timeout {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "時間切れ (max_runtime)")
    }
}
impl std::error::Error for Timeout {}

/// 読めないファイル・ディレクトリがあって、資産の一覧が不完全なスキャン。
/// 前回の資産を残して評価し、一覧から消えたものを解消扱いにしないため、失敗として扱う
#[derive(Debug)]
pub struct Incomplete(pub Vec<String>);
impl std::fmt::Display for Incomplete {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        const SHOW: usize = 5;
        write!(
            f,
            "読めないものがある {} 件: {}",
            self.0.len(),
            self.0.iter().take(SHOW).cloned().collect::<Vec<_>>().join(", ")
        )?;
        if self.0.len() > SHOW {
            write!(f, " ほか {} 件", self.0.len() - SHOW)?;
        }
        Ok(())
    }
}
impl std::error::Error for Incomplete {}

#[derive(Default)]
pub struct Ctx {
    pub deadline: Option<Instant>,
    /// cbomops 自身のデータ (走査から外す)
    pub data_dir_host: Option<String>,
    /// 読めなかったもの (ホスト上のパスと理由)
    pub read_errors: std::cell::RefCell<Vec<String>>,
}

impl Ctx {
    pub fn check(&self) -> Result<()> {
        if self.deadline.is_some_and(|d| Instant::now() > d) {
            bail!(Timeout);
        }
        Ok(())
    }

    /// 読めなかったものを記録する。無い (NotFound) ものは記録しない (辿ってから開くまでの間に消えたもの、
    /// 置いていない設定ファイルなど)。権限がない・入出力の失敗などは、資産の一覧が不完全になるので記録する
    pub fn read_failed(&self, p: &std::path::Path, e: &std::io::Error) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return;
        }
        let hp = crate::host::unhpath(p);
        log::debug!("読めない: {hp} ({e})");
        self.read_errors.borrow_mut().push(format!("{hp} ({})", e.kind()));
    }

    /// 記録した読み取りの失敗があれば Incomplete にする
    pub fn finish(&self) -> Result<()> {
        let errs = self.read_errors.take();
        if !errs.is_empty() {
            bail!(Incomplete(errs));
        }
        Ok(())
    }
}

pub fn run_unit(cfg: &Config, u: &Unit) -> Result<Vec<Asset>> {
    let t = &u.target;
    let maxrt = parse_duration(&t.max_runtime)?;
    let ctx = Ctx {
        deadline: (maxrt > 0).then(|| Instant::now() + Duration::from_secs(maxrt as u64)),
        data_dir_host: Some(cfg.data_dir.trim_end_matches('/').to_string()),
        ..Default::default()
    };
    let mut assets = match t.kind.as_str() {
        "files" => {
            let mut ex = t.exclude.clone();
            if t.default_excludes {
                ex.extend(crate::config::DEFAULT_EXCLUDES.iter().map(|s| s.to_string()));
            }
            let o = files::FileOpts {
                exclude: &ex,
                max_size: parse_size(&t.max_file_size)?,
                max_files: t.max_files,
                follow_symlinks: t.follow_symlinks,
            };
            let mut out = vec![];
            for r in &u.roots {
                out.extend(files::scan_tree(r, &o, &ctx)?);
            }
            out
        }
        "tls" | "tls-listening" => {
            let timeout = Duration::from_secs(parse_duration(&cfg.tools.tls_timeout)?.max(1) as u64);
            let p = tls::Prober::new(&cfg.tools.openssl, &cfg.tools.openssl_conf, timeout)?;
            let mut out = vec![];
            for (h, port) in &u.endpoints {
                ctx.check()?;
                match p.probe(h, *port, &ctx)? {
                    Some(a) => out.extend(a),
                    None if t.kind == "tls" => out.push(Asset {
                        kind: crate::asset::TLS.into(),
                        id: tls::endpoint_name(h, *port),
                        name: tls::endpoint_name(h, *port),
                        location: format!("tls://{}", tls::endpoint_name(h, *port)),
                        error: Some("TLS で接続できない".into()),
                        ..Default::default()
                    }),
                    None => log::debug!("{}: TLS ではない", tls::endpoint_name(h, *port)),
                }
            }
            out
        }
        "libraries" => libs::scan()?,
        "config" => confs::scan(&t.kinds, &ctx),
        k => bail!("未知の type: {k}"),
    };
    ctx.finish()?;
    // 同じ id が重なったら後ろに番号を付ける
    let mut seen = std::collections::HashMap::<String, usize>::new();
    for a in &mut assets {
        let n = seen.entry(a.id.clone()).or_insert(0);
        if *n > 0 {
            a.id = format!("{}~{n}", a.id);
        }
        *n += 1;
    }
    Ok(assets)
}
