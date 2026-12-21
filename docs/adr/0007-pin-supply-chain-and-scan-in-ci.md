# 0007. Actions とベースイメージを固定し、CI で依存の脆弱性と秘密を検査する

- 状態: 採用
- 日付: 2026-12-20

## 背景

CI の GitHub Actions はタグ (`@v4` など) で、コンテナのベースイメージもタグで指定していた。
タグは後から別の中身に付け替えられるので、Actions やイメージが差し替えられても気づけない。
依存クレートの既知の脆弱性も、コミットに秘密が入っていないかも、CI では確かめていなかった。

## 決定

- Actions はコミットの SHA で、ベースイメージ (rust・debian・CI の rockylinux) は digest で固定し、
  人が読めるようにタグを横に書く。checkout は `persist-credentials: false` にする
- 固定したものの更新は Dependabot (cargo・github-actions・docker、週 1 回) に PR を出させる
- CI に `audit` ジョブ (cargo-audit 0.23.0 を `--locked` で入れて `cargo audit`) と、
  `secrets` ジョブ (gitleaks 8.30.1 をリリースの sha256 で確かめてから履歴全体を検査) を足す。
  試験用の鍵 (`tests/fixtures`) は `.gitleaks.toml` で外す
- `cargo fmt --check` も CI で確かめる

## 検討した他の案

- gitleaks の公式の Action を使う: 中でバイナリを取ってくる処理を自分で確かめられない。
  版と sha256 を CI に書いて自分で取ってくる
- タグのまま使う: 上記のとおり差し替えに気づけない

## 結果

- Actions やイメージを上げるときは SHA / digest とタグのコメントを一緒に直す (Dependabot の PR はそうなる)
- `dtolnay/rust-toolchain` は `stable` ブランチの SHA で固定しているので、Dependabot では更新されない。ときどき手で上げる
- gitleaks と cargo-audit の版を上げるときは、版と sha256 を一緒に直す
- RustSec に新しい勧告が出ると、コードを変えていなくても `audit` ジョブが落ちる
