//! 試験で共有するもの。Slack の Incoming Webhook の代わりに要求を受けて記録する HTTP サーバー
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

pub struct FakeSlack {
    /// Webhook の URL (http://127.0.0.1:<port>/services/test)
    pub url: String,
    bodies: Arc<Mutex<Vec<String>>>,
    status: Arc<AtomicU16>,
}

impl FakeSlack {
    /// 受けた要求の本文を記録し、status (既定 200) と本文 "ok" を返す
    pub fn start() -> FakeSlack {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/services/test", l.local_addr().unwrap());
        let bodies = Arc::new(Mutex::new(vec![]));
        let status = Arc::new(AtomicU16::new(200));
        let (b, s) = (bodies.clone(), status.clone());
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { continue };
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; len];
                let _ = r.read_exact(&mut body);
                b.lock().unwrap().push(String::from_utf8_lossy(&body).into_owned());
                let code = s.load(Ordering::SeqCst);
                let text = if code == 200 { "ok" } else { "error" };
                let _ = write!(
                    c,
                    "HTTP/1.1 {code} X\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                );
            }
        });
        FakeSlack { url, bodies, status }
    }

    /// 次からの応答の status (送信の失敗を作るときは 500 など)
    pub fn set_status(&self, code: u16) {
        self.status.store(code, Ordering::SeqCst);
    }

    /// これまでに受けた要求の本文を取り出す (取り出したものは消える)
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.bodies.lock().unwrap())
    }
}

/// Webhook の URL を渡す環境変数を設定する。環境変数はプロセス全体のものなので、
/// 試験ごとに別の名前を使い、cfg.notify.slack.webhook_env にその名前を入れる
pub fn set_webhook_env(name: &str, url: &str) {
    // SAFETY: この名前を読み書きするのは、この試験だけ
    unsafe { std::env::set_var(name, url) };
}

/// 試験用の設定。data_dir は dir の下、Slack は FakeSlack に送る (webhook_env は試験ごとに別の名前)、
/// PQC の要約は送らない (送る内容に数えないため)
pub fn notify_cfg(
    dir: &std::path::Path,
    slack: &FakeSlack,
    env: &str,
    targets: Vec<cbomops::config::Target>,
) -> cbomops::config::Config {
    let mut c = cbomops::config::Config {
        data_dir: dir.join("data").to_string_lossy().into(),
        secrets_file: String::new(),
        ..Default::default()
    };
    c.notify.suppress_file = String::new();
    c.notify.slack.enabled = true;
    c.notify.slack.webhook_env = env.into();
    c.notify.pqc.mode = "off".into();
    // 試験から外のフィードを取りに行かない
    c.notify.news.enabled = false;
    c.targets = targets;
    set_webhook_env(env, &slack.url);
    cbomops::config::validate(&c).unwrap();
    c
}

pub fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/files").join(name)
}
