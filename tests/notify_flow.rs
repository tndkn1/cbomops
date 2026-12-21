//! 通知するかどうかと、実行の結果・終了コード (偽の Slack に送って確かめる)

mod common;

use cbomops::config::{OneOrMany, Target};
use cbomops::notify::exit;
use cbomops::pipeline::{self, RunOpts};
use common::{FakeSlack, notify_cfg};

fn files_target(dir: &std::path::Path, max_files: u64) -> Target {
    Target {
        id: "t".into(),
        kind: "files".into(),
        path: OneOrMany::One(dir.to_string_lossy().into()),
        max_files,
        ..Default::default()
    }
}

fn last_result(cfg: &cbomops::config::Config) -> (String, serde_json::Value) {
    let r = pipeline::open_store(cfg).unwrap().recent_runs(1).unwrap().remove(0);
    // (started, finished, result, summary)
    (r.2, serde_json::from_str(&r.3).unwrap())
}

/// 2 ファイルあるディレクトリを max_files: 1 で調べる (ファイル数の上限でスキャンが失敗する)
fn failing_scan(d: &std::path::Path) -> Target {
    let t = d.join("t");
    std::fs::create_dir_all(&t).unwrap();
    std::fs::write(t.join("a.txt"), "a").unwrap();
    std::fs::write(t.join("b.txt"), "b").unwrap();
    files_target(&t, 1)
}

/// issue #2: スキャンの失敗の警告だけがある実行が quiet_when_empty で通知されず、結果も ok になっていた
#[test]
fn scan_failure_alone_is_notified_and_not_ok() {
    let d = tempfile::tempdir().unwrap();
    let slack = FakeSlack::start();
    let cfg = notify_cfg(d.path(), &slack, "CBOMOPS_TEST_WEBHOOK_FAIL", vec![failing_scan(d.path())]);
    assert!(cfg.notify.policy.quiet_when_empty && cfg.notify.policy.notify_warnings, "既定値で確かめる");

    let code = pipeline::run(&cfg, &RunOpts::default()).unwrap();
    assert_eq!(code, exit::SCAN_FAILED);
    let sent = slack.take();
    assert_eq!(sent.len(), 1, "警告だけでも通知する");
    assert!(sent[0].contains("スキャン失敗") && sent[0].contains("max_files"), "{}", sent[0]);
    let (result, summary) = last_result(&cfg);
    assert_eq!(result, "scan-failed");
    assert_eq!(summary["scan_failed"], 1);
}

#[test]
fn notify_warnings_false_is_respected() {
    let d = tempfile::tempdir().unwrap();
    let slack = FakeSlack::start();
    let mut cfg = notify_cfg(d.path(), &slack, "CBOMOPS_TEST_WEBHOOK_NOWARN", vec![failing_scan(d.path())]);
    cfg.notify.policy.notify_warnings = false;

    let code = pipeline::run(&cfg, &RunOpts::default()).unwrap();
    assert!(slack.take().is_empty(), "警告を通知しない設定なら、ほかに内容がなければ送らない");
    // 通知しなくても、失敗は終了コードと結果で分かる
    assert_eq!(code, exit::SCAN_FAILED);
    assert_eq!(last_result(&cfg).0, "scan-failed");
}

#[test]
fn nothing_to_report_stays_quiet() {
    let d = tempfile::tempdir().unwrap();
    let t = d.path().join("t");
    std::fs::create_dir_all(&t).unwrap();
    std::fs::write(t.join("a.txt"), "暗号資産ではない").unwrap();
    let slack = FakeSlack::start();
    let cfg = notify_cfg(d.path(), &slack, "CBOMOPS_TEST_WEBHOOK_QUIET", vec![files_target(&t, 0)]);

    assert_eq!(pipeline::run(&cfg, &RunOpts::default()).unwrap(), exit::OK);
    assert!(slack.take().is_empty(), "警告も検出もなければ quiet_when_empty で送らない");
    assert_eq!(last_result(&cfg).0, "ok");
}

#[test]
fn notify_failure_wins_over_scan_failure() {
    let d = tempfile::tempdir().unwrap();
    let slack = FakeSlack::start();
    slack.set_status(500);
    let cfg = notify_cfg(d.path(), &slack, "CBOMOPS_TEST_WEBHOOK_BOTH", vec![failing_scan(d.path())]);

    // 通知も送れないなら、人に伝わっていないことのほうを優先して知らせる
    assert_eq!(pipeline::run(&cfg, &RunOpts::default()).unwrap(), exit::NOTIFY_FAILED);
    let (result, summary) = last_result(&cfg);
    assert_eq!(result, "notify-failed");
    assert_eq!(summary["scan_failed"], 1);
}
