# 0015. CI で SBOM と cbomops 自身の CBOM を作る

- 状態: 採用
- 日付: 2026-12-26

## 背景

CI は依存の脆弱性と秘密を検査していたが (0007)、ビルドしたものに何が入っているかの記録は残していなかった。
`docs/examples/sbom.json` は直接の依存だけの例で、ビルドに追従しない。
cbomops は TLS (rustls) とハッシュ (sha2) を使うので、使う暗号の記録 (CBOM) も要る。
`cbomops cbom` が出すのは調べたホストの資産で、cbomops 自身の暗号ではない。

## 決定

- SBOM は cargo-cyclonedx 0.5.10 を `--locked` で入れて作る。`cargo tree` で見た実際の依存が漏れていないことを確かめる
- CBOM は `examples/self_cbom` で作る。TLS の版・暗号スイート・鍵交換・署名は rustls の既定の設定から読み、
  rustls の外で使うもの (sha2・hmac・openssl コマンド) だけを手で補う。そのため rustls を dev-dependencies に足す
  (すでに間接の依存にあり、配布するバイナリの依存は増えない)
- 名前が暗号に見えるのに分類していない依存があれば、CBOM を作らずに CI を落とす
- イメージの SBOM は syft 1.58.0 をリリースの sha256 で確かめてから作る
- どれも CycloneDX 1.6 の JSON にし、CI の成果物として残す。作る手順は `scripts/sbom.sh` にまとめる

## 検討した他の案

- CBOM を手書きの JSON で置く: 依存の更新で暗号が変わっても気づけない
- CBOM を `cbomops` のサブコマンドにする: 運用で使わない機能と依存が、配布するバイナリに入る
- syft だけで済ませる: Cargo.lock からは使わない依存との区別がつかず、バイナリからは Rust の依存が読めない
- syft や cargo-cyclonedx の公式の Action を使う: 中で取ってくるものを自分で確かめられない (0007 と同じ理由)

## 結果

- cargo-cyclonedx は、有効にしていない任意の依存 (ring、quinn など) も載せる。漏れはないが、実際より多い
- 分類の検査は名前で見るので、名前から暗号と分からない依存は拾えない。依存を足すときに人が確かめる
- 対象は x86_64 の Linux だけ。openssl コマンドの方式は実行先で決まるので、CBOM には呼ぶことだけを書く
- まだリリースもイメージの公開もしていないので、CI の成果物 (保存期間あり) に残すだけにする。
  公開を始めるときは、同じファイルをリリースとイメージに添える
- cargo-cyclonedx と syft の版は Dependabot では更新されない。syft は版と sha256 を一緒に直す
