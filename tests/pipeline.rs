//! 実物の鍵・証明書 (tests/fixtures) と本物の openssl s_server を使った試験

use cbomops::asset::Asset;
use cbomops::config::{Config, OneOrMany, Target};
use cbomops::notify::Notifier;
use cbomops::pipeline::{self, RunOpts};
use cbomops::scan::{Ctx, files, tls};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/files")
}

fn scan_dir(p: &Path) -> Vec<Asset> {
    let o = files::FileOpts { exclude: &[], max_size: 1 << 20, max_files: 0, follow_symlinks: false };
    files::scan_tree(&p.to_string_lossy(), &o, &Ctx::default()).unwrap()
}

fn find<'a>(a: &'a [Asset], file: &str, kind: &str) -> &'a Asset {
    a.iter()
        .find(|x| x.location.ends_with(&format!("/{file}")) && x.kind == kind)
        .unwrap_or_else(|| panic!("{file} ({kind}) がない"))
}

#[test]
fn parses_fixture_files() {
    let a = scan_dir(&fixtures());
    let k = |f: &str, kind: &str| {
        let x = find(&a, f, kind);
        (x.algorithm.clone().unwrap_or_default(), x.key_bits, x.curve.clone(), x.encrypted)
    };
    assert_eq!(k("rsa1024.pkcs8.key", "private-key"), ("RSA".into(), Some(1024), None, Some(false)));
    assert_eq!(k("rsa2048.pkcs1.key", "private-key"), ("RSA".into(), Some(2048), None, Some(false)));
    assert_eq!(k("ec256.sec1.key", "private-key"), ("EC".into(), Some(256), Some("P-256".into()), Some(false)));
    assert_eq!(k("ed25519.key", "private-key"), ("Ed25519".into(), Some(256), None, Some(false)));
    assert_eq!(k("mldsa65.key", "private-key").0, "ML-DSA-65");
    assert_eq!(k("mlkem768.key", "private-key").0, "ML-KEM-768");
    assert_eq!(k("enc.key", "private-key").3, Some(true));
    assert_eq!(k("ec256.pub.pem", "public-key"), ("EC".into(), Some(256), Some("P-256".into()), None));
    assert_eq!(k("id_ecdsa", "private-key"), ("EC".into(), Some(384), Some("P-384".into()), Some(true)));
    assert_eq!(k("id_rsa1024", "private-key"), ("RSA".into(), Some(1024), None, Some(false)));
    assert_eq!(k("id_rsa3072.pub:1", "public-key"), ("RSA".into(), Some(3072), None, None));
    assert_eq!(k("dh1024.pem", "parameters"), ("DH".into(), Some(1024), None, None));

    let c = find(&a, "weak-sha1.crt", "certificate");
    assert_eq!(c.signature_algorithm.as_deref(), Some("sha1WithRSAEncryption"));
    assert_eq!(c.name, "weak.example");
    assert!(c.self_signed);
    let c = find(&a, "mldsa.crt", "certificate");
    assert_eq!(c.algorithm.as_deref(), Some("ML-DSA-65"));
    assert_eq!(c.signature_algorithm.as_deref(), Some("ML-DSA-65"));
    let c = find(&a, "expired.crt", "certificate");
    assert_eq!(c.not_after, Some(1609459200)); // 2021-01-01T00:00:00Z
    let d = find(&a, "soon.der", "certificate");
    assert_eq!(d.san, vec!["soon.example", "10.0.0.1"]);
    // 同じ証明書は PEM と DER で同じ指紋
    assert_eq!(d.fingerprint, find(&a, "soon.crt", "certificate").fingerprint);

    let bundle: Vec<&Asset> = a.iter().filter(|x| x.location.ends_with("/bundle.pem")).collect();
    assert_eq!(bundle.len(), 6);
    assert!(bundle.iter().all(|x| x.bundle_size == Some(6) && x.is_ca));
    let comb: Vec<&str> = a.iter().filter(|x| x.location.ends_with("/combined.pem")).map(|x| x.kind.as_str()).collect();
    assert_eq!(comb, vec!["certificate", "private-key"]);
    let ak: Vec<&Asset> = a.iter().filter(|x| x.location.contains("/authorized_keys:")).collect();
    assert_eq!(ak.len(), 2);
    assert!(ak[0].name.contains("alice@host"));
}

fn have_openssl() -> bool {
    Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success())
}

fn openssl(args: &[&str]) {
    let st = Command::new("openssl").args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
    assert!(st.success(), "openssl {args:?}");
}

fn cfg_for(dir: &Path, targets: Vec<Target>) -> Config {
    let mut c = Config {
        data_dir: dir.join("data").to_string_lossy().into(),
        secrets_file: String::new(),
        ..Default::default()
    };
    c.notify.suppress_file = dir.join("accepted.tsv").to_string_lossy().into();
    c.notify.slack.enabled = false;
    c.targets = targets;
    cbomops::config::validate(&c).unwrap();
    c
}

#[test]
fn daily_flow_new_and_resolved() {
    let d = tempfile::tempdir().unwrap();
    let certs = d.path().join("srv");
    std::fs::create_dir_all(&certs).unwrap();
    for f in ["expired.crt", "weak-sha1.crt", "rsa1024.pkcs8.key", "bundle.pem", "id_ed25519"] {
        std::fs::copy(fixtures().join(f), certs.join(f)).unwrap();
    }
    std::fs::write(d.path().join("accepted.tsv"), "KEY-WEAK * */rsa1024.pkcs8.key 2999-01-01 移行予定\n").unwrap();
    let t = Target {
        id: "srv".into(),
        kind: "files".into(),
        path: OneOrMany::One(certs.to_string_lossy().into()),
        ..Default::default()
    };
    let cfg = cfg_for(d.path(), vec![t]);
    let o = RunOpts { no_notify: true, ..Default::default() };
    assert_eq!(pipeline::run(&cfg, &o).unwrap(), 0);

    let st = pipeline::open_store(&cfg).unwrap();
    let rows = st.query("WHERE state='open'", &[]).unwrap();
    let get = |rule: &str, file: &str| {
        rows.iter()
            .find(|r| r.f.rule == rule && r.f.location.ends_with(file))
            .unwrap_or_else(|| panic!("{rule} {file} がない"))
    };
    let e = get("CERT-EXPIRED", "/expired.crt");
    assert_eq!((e.f.severity.as_str(), e.class.as_str(), e.eligible), ("CRITICAL", "active", true));
    assert_eq!(get("CERT-WEAK-KEY", "/weak-sha1.crt").f.severity, "HIGH");
    assert_eq!(get("KEY-WEAK", "/rsa1024.pkcs8.key").class, "suppressed:accepted");
    assert!(get("PQC-VULNERABLE-KEY", "/bundle.pem").class.starts_with("noise:bundle"));
    // PQC は既定 (summary) では個別に通知しない
    assert!(!get("PQC-VULNERABLE-KEY", "/id_ed25519").eligible);

    // CBOM が出ている
    let bom: serde_json::Value =
        serde_json::from_slice(&std::fs::read(cfg.data().join("cbom/latest.cdx.json")).unwrap()).unwrap();
    assert_eq!(bom["specVersion"], "1.6");
    let comps = bom["components"].as_array().unwrap();
    assert!(comps.iter().any(|c| c["cryptoProperties"]["assetType"] == "certificate"));
    assert!(comps.iter().any(|c| c["bom-ref"] == "crypto/algorithm/RSA-1024"));

    // 期限切れの証明書を消すと解消になる
    std::fs::remove_file(certs.join("expired.crt")).unwrap();
    assert_eq!(pipeline::run(&cfg, &RunOpts { force: true, ..o.clone() }).unwrap(), 0);
    let r = st.query("WHERE rule='CERT-EXPIRED'", &[]).unwrap();
    assert_eq!(r[0].state, "resolved");

    // 単位を設定から外すと、その検出はすべて解消
    let cfg2 = cfg_for(d.path(), vec![]);
    pipeline::run(&cfg2, &o).unwrap();
    assert!(st.query("WHERE state='open'", &[]).unwrap().is_empty());
}

/// root は権限で読み取りを止められないので、読めないファイルの試験はできない
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn chmod(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// issue #1: 読めないディレクトリ・ファイルがあると資産が消え、既存の検出を解消と誤判定していた
#[test]
fn unreadable_paths_do_not_resolve_findings() {
    if is_root() {
        eprintln!("root では読み取りの失敗を作れないので省略");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let certs = d.path().join("srv");
    for sub in ["a", "b"] {
        std::fs::create_dir_all(certs.join(sub)).unwrap();
    }
    std::fs::copy(fixtures().join("expired.crt"), certs.join("a/expired.crt")).unwrap();
    std::fs::copy(fixtures().join("weak-sha1.crt"), certs.join("b/weak-sha1.crt")).unwrap();
    let t = Target {
        id: "srv".into(),
        kind: "files".into(),
        path: OneOrMany::One(certs.to_string_lossy().into()),
        ..Default::default()
    };
    let cfg = cfg_for(d.path(), vec![t]);
    let o = RunOpts { no_notify: true, force: true, ..Default::default() };
    let st = pipeline::open_store(&cfg).unwrap();
    let state = |rule: &str| st.query("WHERE rule=?", &[&rule]).unwrap()[0].state.clone();
    let unit = || st.units().unwrap().remove("srv").unwrap();

    pipeline::run(&cfg, &o).unwrap();
    assert_eq!(state("CERT-EXPIRED"), "open");
    assert_eq!(unit().last_scan_status.as_deref(), Some("ok"));
    let count = unit().asset_count;

    // ディレクトリを読めなくする
    chmod(&certs.join("a"), 0o000);
    pipeline::run(&cfg, &o).unwrap();
    chmod(&certs.join("a"), 0o755);
    assert_eq!(state("CERT-EXPIRED"), "open", "読めないだけで解消にしない");
    assert_eq!(state("CERT-WEAK-SIGNATURE"), "open");
    let u = unit();
    assert_eq!(u.last_scan_status.as_deref(), Some("incomplete"));
    assert!(u.last_scan_error.as_deref().unwrap_or("").contains("/a"), "{:?}", u.last_scan_error);
    assert_eq!(u.asset_count, count, "前回の資産の一覧を残す");

    // ファイルを読めなくする
    chmod(&certs.join("a/expired.crt"), 0o000);
    pipeline::run(&cfg, &o).unwrap();
    chmod(&certs.join("a/expired.crt"), 0o644);
    assert_eq!(state("CERT-EXPIRED"), "open");
    assert_eq!(unit().last_scan_status.as_deref(), Some("incomplete"));

    // 読めるように戻して全体を確かめたあとは、実際に消したものは解消になる
    pipeline::run(&cfg, &o).unwrap();
    assert_eq!(unit().last_scan_status.as_deref(), Some("ok"));
    assert_eq!(state("CERT-EXPIRED"), "open");
    std::fs::remove_file(certs.join("a/expired.crt")).unwrap();
    pipeline::run(&cfg, &o).unwrap();
    assert_eq!(state("CERT-EXPIRED"), "resolved");
    assert_eq!(state("CERT-WEAK-SIGNATURE"), "open");
}

#[test]
fn slack_payload_shape() {
    use cbomops::notify::{Report, slack::Slack};
    use cbomops::rules::Finding;
    use cbomops::store::Row;
    let cfg = Config::default();
    let row = |rule: &str, sev: &str, detail: &str| Row {
        f: Finding {
            key: format!("u|{rule}|a"),
            unit: "srv".into(),
            rule: rule.into(),
            category: "expiry".into(),
            severity: sev.into(),
            asset_id: "a".into(),
            asset_name: "www.example.com".into(),
            location: "/etc/nginx/www.pem".into(),
            detail: detail.into(),
            fix: "更新する".into(),
            ..Default::default()
        },
        first_seen: "2026-12-01".into(),
        ..Default::default()
    };
    let rp = Report {
        host: "web-01".into(),
        date: "2026-12-19".into(),
        items: vec![
            (row("CERT-EXPIRED", "CRITICAL", "期限切れ (2026-12-18、1 日前)"), "new".into()),
            (row("CERT-WEAK-KEY", "HIGH", "公開鍵が弱い: RSA 1024 bit"), "remind".into()),
        ],
        ..Default::default()
    };
    let s = Slack { cfg: &cfg.notify.slack, policy: &cfg.notify.policy };
    let p = s.render(&rp);
    assert_eq!(p["text"], "CBOM web-01 2026-12-19: 通知 2 件 (新規 1 / 継続 1)");
    let b = p["blocks"].as_array().unwrap();
    assert!(b[1]["text"]["text"].as_str().unwrap().starts_with("<!here> "));
    let body = b[2]["text"]["text"].as_str().unwrap();
    // 同じ資産の検出は 1 行にまとまる
    assert!(body.starts_with(":red_circle: *証明書の期限切れ / 弱い鍵* `www.example.com` 期限切れ"), "{body}");
    assert!(body.contains(":new:"));
    assert!(body.contains(":bulb: 更新する"));
}

#[test]
fn slack_news_section() {
    use cbomops::news::{NewsItem, Region};
    use cbomops::notify::{Report, slack::Slack};
    let cfg = Config::default();
    let rp = Report {
        host: "web-01".into(),
        date: "2026-12-19".into(),
        news: vec![
            NewsItem {
                source: "Example Blog".into(),
                title: "ML-KEM in TLS".into(),
                link: "https://example.com/a".into(),
                published: 1_797_004_781,
                ja: Some(("TLS で ML-KEM を使う".into(), "ハイブリッド鍵交換が既定になった。".into())),
                ..Default::default()
            },
            NewsItem {
                source: "Other".into(),
                title: "<!channel> & co".into(),
                link: "https://example.com/b".into(),
                published: 1_797_004_781,
                ..Default::default()
            },
            NewsItem {
                region: Region::Japan,
                source: "JPCERT/CC".into(),
                title: "注意喚起: 暗号ライブラリの脆弱性".into(),
                link: "https://www.jpcert.or.jp/at/2026/at260001.html".into(),
                published: 1_797_004_781,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert!(!rp.is_empty(), "ニュースだけでも送る内容に数える");
    let s = Slack { cfg: &cfg.notify.slack, policy: &cfg.notify.policy };
    let p = s.render(&rp);
    assert_eq!(p["text"], "CBOM web-01 2026-12-19: 通知対象なし");
    let b = p["blocks"].as_array().unwrap();
    assert!(!b[1]["text"]["text"].as_str().unwrap().contains("<!here>"), "ニュースだけならメンションしない");
    let body = b
        .iter()
        .filter_map(|x| x["text"]["text"].as_str())
        .find(|t| t.starts_with("*暗号のニュース*"))
        .expect("ニュースの節");
    let lines: Vec<&str> = body.lines().collect();
    assert!(lines[1].starts_with(":newspaper: <https://example.com/a|TLS で ML-KEM を使う>  _Example Blog "), "{body}");
    assert_eq!(lines[2], "      ハイブリッド鍵交換が既定になった。");
    // 訳がなければ原文と分かるようにし、フィードの文字列で Slack の記法を作らせない
    assert!(lines[3].starts_with(":newspaper: <https://example.com/b|&lt;!channel&gt; &amp; co> _(原文)_"), "{body}");
    assert_eq!(lines.len(), 4, "日本の記事は別の節に載せる: {body}");
    // 日本の枠は海外の後ろに別の節で。もともと日本語なので原文の印は付けない
    let ja = b
        .iter()
        .filter_map(|x| x["text"]["text"].as_str())
        .find(|t| t.starts_with("*暗号のニュース (日本)*"))
        .expect("日本の節");
    let jl: Vec<&str> = ja.lines().collect();
    assert!(
        jl[1].starts_with(
            ":newspaper: <https://www.jpcert.or.jp/at/2026/at260001.html|注意喚起: 暗号ライブラリの脆弱性>  _JPCERT/CC "
        ),
        "{ja}"
    );
    let pos = |h: &str| b.iter().position(|x| x["text"]["text"].as_str().is_some_and(|t| t.starts_with(h))).unwrap();
    assert!(pos("*暗号のニュース*") < pos("*暗号のニュース (日本)*"));
}

/// 空いているポートで openssl s_server を立てる
struct Server(std::process::Child, u16, #[allow(dead_code)] tls::TempConf);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn server(dir: &Path, extra: &[&str]) -> Server {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let key = fixtures().join("ec256.sec1.key");
    let crt = dir.join("server.crt");
    if !crt.exists() {
        // 期限が試験の日付に左右されないように、その場で作る
        openssl(&[
            "req",
            "-x509",
            "-new",
            "-key",
            &key.to_string_lossy(),
            "-days",
            "30",
            "-subj",
            "/CN=tls.example",
            "-out",
            &crt.to_string_lossy(),
        ]);
    }
    let mut args = vec![
        "s_server".to_string(),
        "-accept".into(),
        format!("127.0.0.1:{port}"),
        "-cert".into(),
        crt.to_string_lossy().into(),
        "-key".into(),
        key.to_string_lossy().into(),
        "-quiet".into(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    // 調べる側と同じく、RHEL 9 系でも TLS 1.0 に応じられるようにする
    let conf = tls::TempConf::write(tls::PERMISSIVE_CONF).unwrap();
    let ch = Command::new("openssl")
        .env("OPENSSL_CONF", conf.path())
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Server(ch, port, conf)
}

#[test]
fn tls_probe_against_s_server() {
    if !have_openssl() {
        eprintln!("openssl がないので省略");
        return;
    }
    let p = tls::Prober::new("", "builtin", std::time::Duration::from_secs(5)).unwrap();
    let d = tempfile::tempdir().unwrap();
    let ctx = Ctx::default();

    // 古いプロトコルと匿名の暗号スイートを許すサーバー
    let s = server(d.path(), &["-cipher", "ALL:@SECLEVEL=0"]);
    let a = p.probe("127.0.0.1", s.1, &ctx).unwrap().expect("TLS で応じるはず");
    let ep = &a[0];
    assert_eq!(ep.kind, "tls-endpoint");
    assert!(ep.protocols.contains(&"TLSv1".to_string()), "{:?}", ep.protocols);
    assert!(ep.protocols.contains(&"TLSv1.3".to_string()));
    assert!(!ep.weak_ciphers.is_empty());
    assert_eq!(ep.verify.as_deref(), Some("18 (self-signed certificate)"));
    let cert = a.iter().find(|x| x.kind == "certificate").unwrap();
    assert_eq!(cert.name, "tls.example");
    assert!(matches!(cert.days_left(chrono::Utc::now().timestamp()), Some(29..=30)));
    let f = cbomops::rules::evaluate("t", &a, &Config::default().rules, chrono::Utc::now().timestamp());
    let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
    assert!(rules.contains(&"TLS-OLD-PROTOCOL") && rules.contains(&"TLS-WEAK-CIPHER"), "{rules:?}");
    drop(s);

    // TLS 1.3 のみ
    let s = server(d.path(), &["-tls1_3"]);
    let a = p.probe("127.0.0.1", s.1, &ctx).unwrap().unwrap();
    assert_eq!(a[0].protocols, vec!["TLSv1.3"]);
    let pq_ok = !a[0].untested.iter().any(|u| u.starts_with("耐量子"));
    if pq_ok {
        // OpenSSL 3.5 以上なら ML-KEM のハイブリッドに応じる
        assert!(a[0].pq_groups.iter().any(|g| g.contains("MLKEM")), "{:?}", a[0]);
    }
    drop(s);

    // TLS ではないポート
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            drop(c);
        }
    });
    assert!(p.probe("127.0.0.1", port, &ctx).unwrap().is_none());
}
