//! 解消の通知の再送 (偽の Slack に送って確かめる)

mod common;

use cbomops::config::{OneOrMany, Target};
use cbomops::pipeline::{self, RunOpts};
use common::{FakeSlack, fixture, notify_cfg};

/// issue #3: 解消の通知は今回解消したものだけを対象にしていたため、
/// 送信の失敗や --dry-run / --no-notify を挟むと、二度と送られなかった
#[test]
fn resolved_notice_is_resent_until_delivered() {
    let d = tempfile::tempdir().unwrap();
    let srv = d.path().join("srv");
    std::fs::create_dir_all(&srv).unwrap();
    std::fs::copy(fixture("expired.crt"), srv.join("expired.crt")).unwrap();
    let t = Target {
        id: "srv".into(),
        kind: "files".into(),
        path: OneOrMany::One(srv.to_string_lossy().into()),
        ..Default::default()
    };
    let slack = FakeSlack::start();
    let cfg = notify_cfg(d.path(), &slack, "CBOMOPS_TEST_WEBHOOK_RESOLVED", vec![t]);
    let run = |o: RunOpts| pipeline::run(&cfg, &RunOpts { force: true, ..o }).unwrap();
    // 解消の行には証明書の名前 (CN) が出る
    let resolved_sent =
        |bodies: &[String]| bodies.iter().filter(|b| b.contains("*解消") && b.contains("expired.example")).count();

    // 期限切れを通知する
    assert_eq!(run(RunOpts::default()), 0);
    let sent = slack.take();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains("CERT-EXPIRED") || sent[0].contains("期限切れ"), "{}", sent[0]);

    // 証明書を消すと解消になるが、dry-run なので送らない
    std::fs::remove_file(srv.join("expired.crt")).unwrap();
    run(RunOpts { dry_run: true, ..Default::default() });
    assert!(slack.take().is_empty());
    // --no-notify でも送らない
    run(RunOpts { no_notify: true, ..Default::default() });
    assert!(slack.take().is_empty());
    // 送信に失敗する
    slack.set_status(500);
    assert_eq!(run(RunOpts::default()), 1);
    assert_eq!(resolved_sent(&slack.take()), 1, "送ろうとはする");
    // 次に送れたときに、まだ届いていない解消を送る
    slack.set_status(200);
    assert_eq!(run(RunOpts::default()), 0);
    assert_eq!(resolved_sent(&slack.take()), 1, "届いていない解消を送り直す");
    // 送れたあとは同じ解消を重ねて送らない (ほかに内容がないので何も送らない)
    assert_eq!(run(RunOpts::default()), 0);
    assert!(slack.take().is_empty(), "解消を二度送らない");

    // 再び現れて通知され、また解消したら、その解消は改めて送る
    std::fs::copy(fixture("expired.crt"), srv.join("expired.crt")).unwrap();
    run(RunOpts::default());
    assert_eq!(slack.take().len(), 1);
    std::fs::remove_file(srv.join("expired.crt")).unwrap();
    run(RunOpts::default());
    assert_eq!(resolved_sent(&slack.take()), 1);
}
