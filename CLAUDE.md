# cbomops

Rust の単一バイナリ。運用の形 (分割スキャン・状態 DB・通知の再送と解消・受容リスト・低負荷) は 既存の運用ツール に合わせている。

- テスト: `cargo test` (tests/fixtures の実物の鍵・証明書と、openssl s_server を使う。openssl がなければ TLS の試験は省略)
- `cargo clippy --all-targets` の警告は 0 に保つ
- 整形は `cargo fmt` (設定は rustfmt.toml)。CI で `cargo fmt --check` を確かめている
- 規則を足す・変えるときは `src/rules.rs` の試験と README の「規則」の表を一緒に直す
- 通知の文言・記号・並びも仕様の一部 (`tests/pipeline.rs` の slack_payload_shape)
- 試験から外へ接続しない。ニュース (`notify.news`) は既定で外のフィードと Claude API を使うので、通知を有効にする試験では切り、翻訳は SDK の mock で確かめる
- 秘密鍵は種類・長さ・曲線・パーミッションだけを読む。鍵の値を資産・ログ・CBOM に残さない
- 設定は `deny_unknown_fields`。項目を足したら `config/cbomops.example.yaml` にも書く (試験で読み込みを確かめている)
- フィクスチャの証明書は日付に左右されないもの (十分長い有効期限か固定の過去) にする。
  期限の近い証明書が要る試験は、その場で openssl で作る
- 設計上の判断 (依存・外部コマンドの追加や変更、運用の形を変える・sbom-ops と違える、状態 DB・CBOM・検出の同一性、
  秘密情報の扱い、対応する OS の範囲など) は `docs/adr/` に ADR を同じコミットで足す。書く場面と書き方は `docs/adr/README.md`。
  採用済みの ADR は書き換えず、覆すときは新しい ADR で置き換える
