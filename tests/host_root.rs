//! host_root (コンテナでホストの / を /host にマウントしたとき) の試験。
//! host_root はプロセス全体の設定なので、ほかの試験と別のバイナリにしている

use cbomops::config::Config;

#[test]
fn config_files_with_host_root() {
    // host_root を使って、別のルートの下の設定を読む (コンテナで /host にマウントしたとき)
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    std::fs::create_dir_all(r.join("etc/ssh/sshd_config.d")).unwrap();
    std::fs::write(r.join("etc/ssh/sshd_config"), "Include /etc/ssh/sshd_config.d/*.conf\nCiphers aes256-ctr\n")
        .unwrap();
    std::fs::write(
        r.join("etc/ssh/sshd_config.d/10-legacy.conf"),
        "Ciphers +3des-cbc\nKexAlgorithms curve25519-sha256\nMatch User x\n  MACs hmac-md5\n",
    )
    .unwrap();
    std::fs::create_dir_all(r.join("etc/nginx/sites-enabled")).unwrap();
    std::fs::write(
        r.join("etc/nginx/sites-enabled/default"),
        "server {\n  ssl_protocols TLSv1.1 TLSv1.2;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n",
    )
    .unwrap();
    std::fs::create_dir_all(r.join("etc/crypto-policies")).unwrap();
    std::fs::write(r.join("etc/crypto-policies/config"), "# c\nLEGACY\n").unwrap();
    cbomops::host::set_root(&r.to_string_lossy());
    let ctx = cbomops::scan::Ctx::default();
    let a = cbomops::scan::confs::scan(&[], &ctx);
    // 置いていない設定 (apache・openssl.cnf など) は読み取りの失敗にしない
    assert!(ctx.finish().is_ok());
    let f = cbomops::rules::evaluate("c", &a, &Config::default().rules, 0);
    let got: Vec<(&str, &str, &str)> =
        f.iter().map(|x| (x.rule.as_str(), x.severity.as_str(), x.location.as_str())).collect();
    assert!(got.contains(&("SSH-WEAK-ALGORITHM", "HIGH", "/etc/ssh/sshd_config.d/10-legacy.conf:1")), "{got:?}");
    assert!(got.contains(&("PQC-SSH-KEX", "MEDIUM", "/etc/ssh/sshd_config.d/10-legacy.conf:2")));
    assert!(got.contains(&("CONF-OLD-PROTOCOL", "HIGH", "/etc/nginx/sites-enabled/default:2")));
    assert!(got.contains(&("PQC-CONF-GROUPS", "MEDIUM", "/etc/nginx/sites-enabled/default:3")));
    assert!(got.contains(&("CRYPTO-POLICY-LEGACY", "MEDIUM", "/etc/crypto-policies/config:2")));
    // Match 以降と、後から出た Ciphers は読まない
    assert!(!got.iter().any(|g| g.2.ends_with("sshd_config:2")));
    assert!(!a.iter().any(|x| x.directive.as_deref() == Some("MACs")));

    // issue #1: 読めない設定ファイルがあれば不完全なスキャンにする (root では権限で止められないので省略)
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        let inc = r.join("etc/ssh/sshd_config.d/10-legacy.conf");
        std::fs::set_permissions(&inc, std::fs::Permissions::from_mode(0o000)).unwrap();
        let ctx = cbomops::scan::Ctx::default();
        cbomops::scan::confs::scan(&[], &ctx);
        std::fs::set_permissions(&inc, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = ctx.finish().unwrap_err();
        assert!(e.downcast_ref::<cbomops::scan::Incomplete>().is_some());
        assert!(e.to_string().contains("/etc/ssh/sshd_config.d/10-legacy.conf"), "{e}");
    }
}
