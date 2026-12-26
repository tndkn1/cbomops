# cbomops

[English](README.en.md) · [脆弱性の報告](SECURITY.md) · [変更の提案](CONTRIBUTING.md)

## 外部通信とデータの管理

| 送信先 | 通信する内容 |
|---|---|
| TLS の調査対象 | 指定先やローカルの待受ポートへの TLS 接続 |
| Slack | ホスト名、検出内容、パスや接続先、警告、解消状況、設定に応じて PQC 集計やニュース |
| ニュース配信元 | 設定したフィードの取得要求 |
| Claude API | 採点・翻訳する記事の識別番号、地域、配信元、見出し、抜粋。ホストの検出結果は含めない |

`--dry-run` でも TLS 調査やニュース取得・採点で外部に接続する場合がある。
ファイルだけを調べる例は [英語版の実行手順](README.en.md#try-a-local-scan) を参照。
実際の設定、受容リスト、認証情報、状態 DB、通知やスキャンの出力はリポジトリ外に保管する。
試験鍵は運用に使わない。

[CBOM の例](docs/examples/cbom.json) は試験証明書 1 枚を使い、パスを置き換えたもの。
[SBOM の例](docs/examples/sbom.json) は Cargo.lock の直接依存だけを示し、推移的な依存は含まない。
推移的な依存まで含む SBOM、cbomops 自身が使う暗号の CBOM、コンテナイメージの SBOM は CI がビルドごとに作り、
実行結果の成果物 (`cbomops-sbom-cbom`、`cbomops-image-sbom`) に残す。手元では
`cargo install cargo-cyclonedx --version 0.5.10 --locked` のあと `sh scripts/sbom.sh 出力先` で作れる。

## 概要


ホストの暗号資産 (証明書・鍵・TLS・暗号ライブラリ・暗号の設定) を集めて CycloneDX 1.6 の **CBOM** にし、
毎日評価して **期限切れ・弱い暗号・耐量子暗号 (PQC) への移行の対象** を Slack に通知するツール。
Rust の単一バイナリで、分割スキャンと状態 DB により負荷と重複通知を抑える。
Ubuntu / Debian と RHEL 系 (RHEL 8/9/10、Rocky、Alma) のどちらでも動く。

- **集めるもの** (単位 = `targets` の 1 項目。単位ごとに周期 `every` を変えられる)
  - `files`: ディレクトリ配下の X.509 証明書 (PEM / DER)、秘密鍵・公開鍵 (PKCS#1 / PKCS#8 / SEC1 / OpenSSH)、
    SSH の公開鍵 (`authorized_keys` / `*.pub`)、DH パラメータ、キーストア (`.p12` / `.jks` は在りかだけ)。
    **秘密鍵は種類・長さ・曲線とパーミッションだけを読み、鍵の値はどこにも残さない**
  - `tls` / `tls-listening`: 指定した `host:port`、またはこのホストで待ち受けている全ポートに `openssl s_client` で接続し、
    応じるプロトコル (TLS 1.0〜1.3)・弱い暗号スイート・耐量子の鍵交換 (X25519MLKEM768 など)・証明書チェーン・検証結果を調べる
  - `libraries`: OS パッケージの暗号ライブラリ (OpenSSL / OpenSSH / GnuTLS / NSS / libgcrypt / Nettle / libsodium / mbedTLS /
    wolfSSL / liboqs / python3-cryptography / OpenJDK) の版
  - `config`: `sshd_config` (Include を辿る)、nginx、Apache、RHEL の crypto-policies、`openssl.cnf` の暗号に関わる項目
- **通知すること** (`notify.policy.categories`)
  - `expiry`: 証明書の期限切れ (CRITICAL)、残り 7 日 (HIGH) / 30 日 (MEDIUM) / 60 日 (LOW)、まだ有効でない
  - `weak`: RSA/DSA/DH < 2048 bit・EC < 256 bit・DSA、MD5 / SHA-1 署名、誰でも読める秘密鍵、TLS 1.0/1.1 や SSLv3、
    RC4 / 3DES / NULL / 匿名などの暗号スイート、SSH の CBC・arcfour・hmac-md5・group1-sha1・ssh-dss、
    設定で有効にしている古いプロトコル・弱い暗号、crypto-policies の LEGACY、検証できない証明書
  - `pqc`: 量子計算機で破られる鍵 (RSA / EC / Ed25519 ...)、耐量子の鍵交換に応じない TLS / SSH、
    鍵交換のグループを固定して耐量子のものを外している設定、PQC 非対応のライブラリ (OpenSSL < 3.5、OpenSSH < 9.0 / 9.9)。
    既定では毎日の個別通知にせず、**週 1 回「移行の準備度」の要約** (TLS の何割が ML-KEM に応じるか、量子脆弱な鍵の数、
    優先して移行するもの) を載せる (`notify.pqc`)
- **パッチ適用で止まる**: 次の評価で検出が消えれば「解消」として報告し、以後は通知しない。証明書は指紋で区別するので、
  更新すれば古い証明書の検出は解消になる。`repeat: until_fixed` なら直るまで `remind_every` ごとに催促
- **日々の評価は全単位の最新の資産に対して行う**: 既定ではホームも含めて全単位を毎日スキャンする。
  `every` を延ばした単位は次のスキャンまで前回の資産で評価するので、証明書の残り日数は毎日数え直すが、
  消したファイルの検出はその単位を次にスキャンするまで解消にならない
- **ノイズの除去**: OS や言語のトラストストア (配布される CA 証明書)、CA バンドル、ドキュメント・テストデータの中の鍵。
  期限付きの受容リスト
- **低負荷**: 自分と子プロセスを `nice 19` + `ionice idle` にし、単位ごとの上限時間 (`max_runtime`) と
  1 回の実行の上限 (`scan_budget`、超えた分は翌日に回す) を持つ。キャッシュ・`node_modules`・ツールチェーンなどは走査しない
- **暗号のニュース**: 通知の末尾に、**直近 24 時間** に公開された未通知の記事から、優先度の高いものを
  **海外 3 件・日本 3 件** の別の枠で載せる (`notify.news`)。優先度は Claude API が「暗号の運用 (証明書・鍵・TLS・PQC・電子署名)
  への影響」で 0〜3 点を付け、0 点 (暗号に関係しないもの) は載せない。海外の記事は見出しと要約を日本語にし、
  日本の記事は見出しをそのままに要約だけ付ける。
  既定の取得元は、海外が Cloudflare の cryptography タグ・OpenSSL の公式ブログ・Let's Encrypt、
  日本がデジタル庁の新着・IPA の重要なセキュリティ情報・JPCERT/CC の RSS。
  24 時間以内の記事がない枠は載せない (土日や祝日の翌朝は空になりやすい)。ニュースだけの日も送る。
  採点・翻訳できないときは新しい順に、海外の記事は原文のまま「(原文)」と付けて載せる
- **CBOM**: 実行のたびに `/var/lib/cbomops/cbom/latest.cdx.json` (CycloneDX 1.6、`cryptographic-asset`) を書く。
  `cbomops cbom -o host.cdx.json` でも出せる

## 必要なもの

- Linux (x86_64 / arm64)、systemd
- **openssl** コマンド (TLS の調査に使う)。耐量子の鍵交換を調べるには **OpenSSL 3.5 以上**
  (Ubuntu 25.10 以降、Debian 13 など。古いホストでは「未確認」と表示される。コンテナ版は 3.5 入り)
- パッケージ DB を読む `dpkg-query` か `rpm` (OS に入っている)
- ニュースを載せるなら外向きの https (取得元のフィードと、採点・翻訳に使う `api.anthropic.com`)。
  採点・翻訳には Claude API の認証情報 (`secrets.env` の `ANTHROPIC_API_KEY`) が要る。どちらもなければ `notify.news.enabled: false`
- ホスト全体を見るには root
- ビルドには Rust 1.94.1 以上 (`cargo`)。[ビルド済みのバイナリ](#ビルド済みのバイナリを使う)を使うなら不要

## インストール

```sh
cargo build --release
sudo ./install.sh                     # target/release/cbomops を /opt/cbomops に入れる
sudoedit /etc/cbomops/config.yaml     # targets と notify を確認
sudoedit /etc/cbomops/secrets.env     # SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
                                      # ANTHROPIC_API_KEY=... (ニュースの採点と翻訳。なければ新しい順・原文で載せる)
sudo cbomops test-notify              # Slack に届くか
sudo cbomops run --dry-run --pqc      # 初回スキャン。通知は送らず内容を表示 (通知済みにもしない)
sudo systemctl enable --now cbomops.timer   # 毎日 04:45
```

更新は `git pull && cargo build --release && sudo ./install.sh` (設定は残る)。配置先:

| パス | 内容 |
|---|---|
| `/opt/cbomops/cbomops` | 本体 (`/usr/local/bin/cbomops` から symlink) |
| `/etc/cbomops/config.yaml` | 設定 ([例](config/cbomops.example.yaml)) |
| `/etc/cbomops/secrets.env` | Slack の Webhook URL と Claude API の鍵 (0600) |
| `/etc/cbomops/accepted.tsv` | 期限付きの受容リスト ([例](config/accepted.example.tsv)) |
| `/var/lib/cbomops/` | 資産の一覧 (`assets/`)、CBOM (`cbom/`)、日ごとの結果 (`results/`)、状態 DB (`state.db`)、ログ |

### ビルド済みのバイナリを使う

[リリース](https://github.com/tndkn1/cbomops/releases)に、x86_64 の Linux (glibc 2.28 以上。RHEL 8 以降など) 向けの書庫と、
SBOM・CBOM・チェックサムを置く。GitHub Actions で作ったものかを `gh` で確かめてから入れる。

```sh
v=v0.1.0   # 使う版
gh release download "$v" --repo tndkn1/cbomops
sha256sum -c SHA256SUMS
gh attestation verify "cbomops-$v-x86_64-linux.tar.gz" --repo tndkn1/cbomops
tar -xzf "cbomops-$v-x86_64-linux.tar.gz"
cd "cbomops-$v-x86_64-linux"
sudo ./install.sh ./cbomops           # 更新も同じ (設定は残る)。この後の手順は上と同じ
```

### コンテナで動かす

```sh
docker build -t cbomops .
docker run -d --name cbomops --restart unless-stopped --network host \
  --read-only --tmpfs /tmp --cap-drop ALL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges \
  -v /:/host:ro -v cbomops-data:/var/lib/cbomops \
  -e TZ=Asia/Tokyo -e SLACK_WEBHOOK_URL=https://hooks.slack.com/services/... \
  cbomops
docker exec cbomops cbomops run --dry-run --pqc   # 1 回動かして内容を見る
```

`--network host` はホストの待ち受けポート (`tls-listening`) を調べるため。capability は他のユーザーのファイルを読む
`DAC_READ_SEARCH` だけでよい (外すと `/home/*/.ssh` などを読めない)。ホストの / は読み取り専用でよい
(`CBOMOPS_HOST_ROOT=/host` でホストのパスに読み替える)。毎日 `CBOMOPS_RUN_AT` (既定 04:45) に `run` する。
[container/compose.yaml](container/compose.yaml) も参照。

## 使い方

```sh
cbomops run [--only ID,...] [--force] [--no-scan] [--dry-run] [--no-notify] [--pqc]
cbomops status                # 単位ごとの最終スキャン・所要時間・資産の数・未解消の件数、直近の実行
cbomops targets [-V]          # 設定から展開した単位と、次回スキャンするか (-V は除外・接続先も)
cbomops findings [--all] [--unit 'home:*'] [--category expiry|weak|pqc] [--json]
cbomops assets [--unit ID] [--kind certificate|private-key|tls-endpoint|library|config] [--json]
cbomops cbom [--unit ID] [-o FILE]       # CycloneDX 1.6 の CBOM
cbomops probe tls example.com:443        # 1 回だけ調べて表示 (状態 DB は使わない)
cbomops probe files /etc/nginx
cbomops test-notify [--dry-run]
```

`run` の終了コード: `0` 正常、`1` 通知を送れなかった (次回また送る)、`2` 実行そのものの失敗 (設定の誤りなど)、
`3` スキャンに失敗した単位がある (前回の資産で評価した)。通知を送れず、スキャンにも失敗したときは `1`。
`status` の直近の実行の結果も `ok` / `notify-failed` / `failed` / `scan-failed` で分かれる。

`cbomops -v ...` で詳細ログ。設定ファイルは `-c`、`$CBOMOPS_CONFIG`、`/etc/cbomops/config.yaml` の順に探す。

## 日次の流れ

1. 周期が来た単位だけスキャンして、資産の一覧 (`assets/<単位>.json`) を作り直す。期限切れの長いものから順に `scan_budget` まで。
   `tls-listening` は待ち受けポートの組が変わったら周期前でも調べ直す
   スキャンが失敗した単位や、読めないファイル・ディレクトリがあって不完全だった単位は資産の一覧を置き換えず、
   前回の資産で評価する (一覧から消えたように見えても解消にしない)。読めなかったパスは警告に載り、`status` では `incomplete` になる
2. 全単位の最新の資産を評価して検出を作る (証明書の残り日数はここで毎日数え直す)
3. 状態 DB と突き合わせ、新規 / 継続 / 解消を決める。分類 (有効・ノイズ・受容) と通知条件を評価する
4. CBOM (`cbom/latest.cdx.json`) と今日の検出 (`results/<日付>/`) を書く
5. Slack に 1 通にまとめて送る。送れたものだけ「通知済み」にする (失敗したら次回また送る)。
   解消の通知も同じで、`--dry-run` / `--no-notify` / 送信の失敗で届かなかった解消は、次に送れたときに載せる。
   検出も解消もなく、警告 (スキャンの失敗など) も未通知のニュースもなければ送らない (`quiet_when_empty`)。
   ニュースは送れたときだけ通知済みにし、同じ記事は 2 度載せない (`--dry-run` でも取得と採点・翻訳はするが、通知済みにはしない)。
   PQC の要約は `notify.pqc.every` (既定 7 日) ごと。末尾に単位ごとのスキャン時刻と所要時間、調査対象外にしたもの、警告を載せる

検出の同一性は「単位 + 規則 + 資産」。資産は証明書なら指紋 + 場所、鍵はパス、TLS は host:port、設定は ファイル:行。

通知の例:

```
CBOM web-01 2026-12-19
<!here> 通知 3 件 (新規 2 / 継続 1)
🔴 証明書の期限切れ `www.example.com` 期限切れ (2026-12-18、1 日前)  🆕
      system-files `/etc/nginx/certs/www.pem`
      💡 証明書を更新して、使っているサービスを再読み込みする。不要ならファイルを消す
🟠 古いプロトコル / 弱い暗号スイート `127.0.0.1:443` 古いプロトコルに応じる: TLSv1, TLSv1.1 / ...  未対応 2026-12-01〜
      listening `tls://127.0.0.1:443`
──
耐量子暗号 (PQC) への移行
🌐 TLS: 耐量子の鍵交換に応じる 2 / 5 エンドポイント
📦 OpenSSL 3.0.13: ML-KEM / ML-DSA に非対応 (3.5 から)
📦 OpenSSH 9.6p1: sntrup761x25519 のみ (mlkem768x25519 は 9.9 から)
🔑 量子計算機で破られる鍵: 証明書 12 / 秘密鍵 8 / 公開鍵 4
──
暗号のニュース
📰 TLS で ML-KEM のハイブリッド鍵交換を既定にする  Example Blog 12/12
      ハイブリッドの鍵交換を既定で有効にし、古いクライアントとの互換を保つ方法を説明している。
──
暗号のニュース (日本)
📰 注意喚起: 暗号ライブラリにおける脆弱性について  Example CERT 12/12
      広く使われる暗号ライブラリに、証明書の検証を回避できる脆弱性。修正版への更新を呼びかけている。
```

## 規則

| 規則 | 分類 | 重大度 | 内容 |
|---|---|---|---|
| `CERT-EXPIRED` | expiry | CRITICAL | 期限切れ |
| `CERT-EXPIRING` | expiry | HIGH / MEDIUM / LOW | 残り `high_days` / `medium_days` / `low_days` 未満 |
| `CERT-NOT-YET-VALID` | expiry | LOW | 開始日時が未来 |
| `CERT-WEAK-SIGNATURE` | weak | HIGH (自己署名は LOW) | MD2 / MD5 / SHA-1 の署名 |
| `CERT-WEAK-KEY` / `KEY-WEAK` | weak | CRITICAL (< 1024) / HIGH / MEDIUM (DSA) | 短い RSA・EC、DSA |
| `DH-WEAK-PARAMS` | weak | CRITICAL / HIGH | DH パラメータ < 2048 bit |
| `KEY-WORLD-READABLE` | weak | HIGH (暗号化済みなら LOW) | 誰でも読める秘密鍵 |
| `TLS-OLD-PROTOCOL` | weak | CRITICAL (SSLv3) / HIGH | TLS 1.0 / 1.1 に応じる |
| `TLS-WEAK-CIPHER` | weak | HIGH / MEDIUM | RC4・NULL・EXPORT・匿名・DES (HIGH)、3DES・IDEA・SEED (MEDIUM) |
| `TLS-NO-TLS13` | weak | LOW | TLS 1.3 に応じない |
| `TLS-CERT-UNVERIFIED` | weak | LOW | 証明書を検証できない (自己署名・名前の不一致・中間証明書の不足) |
| `SSH-WEAK-ALGORITHM` | weak | HIGH / MEDIUM | sshd_config で弱い Ciphers / MACs / KexAlgorithms / HostKeyAlgorithms を有効にしている |
| `CONF-OLD-PROTOCOL` | weak | CRITICAL / HIGH / MEDIUM | nginx / Apache / openssl.cnf で古いプロトコルを許している |
| `CONF-WEAK-CIPHER` | weak | MEDIUM / LOW | 暗号スイートの指定で弱いものを有効にしている、`@SECLEVEL=0/1` |
| `CRYPTO-POLICY-LEGACY` | weak | MEDIUM | crypto-policies が LEGACY か `:SHA1` |
| `LIB-EOL` | weak | LOW | OpenSSL < 3.0 (ディストリの延長サポートを確認) |
| `PQC-TLS-KEX` | pqc | MEDIUM | 耐量子 (ML-KEM ハイブリッド) の鍵交換に応じない TLS |
| `PQC-SSH-KEX` | pqc | MEDIUM | KexAlgorithms に耐量子の鍵交換 (mlkem768x25519 / sntrup761x25519) がない |
| `PQC-CONF-GROUPS` | pqc | MEDIUM | `ssl_ecdh_curve` / `Groups` を固定していて耐量子のものがない |
| `PQC-LIB` | pqc | MEDIUM / LOW / INFO | PQC 非対応の OpenSSL (< 3.5) / OpenSSH (< 9.0、< 9.9) |
| `PQC-VULNERABLE-KEY` | pqc | LOW | 量子計算機で破られる鍵 (RSA / EC / DSA / Ed25519 ...) |

規則は `rules.disable` (glob) で止められる。

## 分割の単位の調整

- `files` の 1 単位が重い (時間切れ・`max_files` 超過) なら、`path_glob` で細かく分けるか `exclude` を足す
  (キャッシュ・`node_modules`・`.rustup`・`site-packages`・`.vscode` などは既定で外している。`default_excludes`)
- `cbomops status` の `SEC` と `ASSETS` 列で単位ごとの負荷が分かる
- `scan_budget` を超えた単位は翌日に回る。毎日あふれるなら `every` を延ばす
- 単位を設定から外すと、その単位の検出は解消扱いになる

## 通知ポリシーの例

期限切れと HIGH 以上だけを、直るまで毎日:

```yaml
notify:
  policy: {min_severity: HIGH, repeat: until_fixed, remind_every: 1d}
```

PQC の検出も個別に通知する (要約ではなく):

```yaml
notify:
  policy: {categories: [expiry, weak, pqc], min_severity: MEDIUM}
  pqc: {mode: list}
```

ニュースの取得元・件数・期間を変える、採点・翻訳しない、載せない:

```yaml
notify:
  news:
    feeds: [https://blog.cloudflare.com/tag/post-quantum/rss/]   # 海外の枠
    feeds_ja: []         # 日本の枠を使わない
    max_items: 5
    within: 48h          # 公開から 48 時間以内
    translate: false     # 新しい順・原文のまま載せる (Claude API を使わない。0 点の除外もしない)
    # enabled: false     # ニュースを載せない (外へ取りに行かない)
```

複数のホストで動かすと、各ホストの通知に同じニュースが載る (記事の通知済みはホストごとの状態 DB で数える)。
重ねたくなければ、代表のホスト以外は `enabled: false` にする。

受容リスト (`/etc/cbomops/accepted.tsv`) の書式は `規則 単位 資産 期限 理由` (空白区切り、glob 可。資産は場所・名前・id のどれかに一致)。
期限を過ぎると通常の通知対象に戻り、警告にも出る。

## 注意

- TLS の調査は、相手に何度か (1 エンドポイントにつき 10〜20 回程度) 接続する。`tls-listening` は自ホストの待ち受けポートだけ。
  外部のホストは自分の管理下のものだけを `tls` に書く
- `tools.openssl_conf: builtin` (既定) で、システムの暗号ポリシーを外して接続する
  (自分側の MinProtocol が TLS 1.2 だと、相手が TLS 1.0 に応じるかを確かめられないため)。
  RHEL 9 系の openssl は `OPENSSL_CONF=/dev/null` でも SHA1 の署名を禁じていて TLS 1.0/1.1 の手順が通らないので、
  builtin では `rh-allow-sha1-signatures = yes` も入れた設定を一時ファイルに書いて渡す
- SSLv3 はローカルの openssl が対応していないことが多く、その場合は「未確認」として扱う
- ニュースのフィードは外から来るものとして扱う: https のみ・4 MiB まで・1 フィード 100 件まで・DTD は受け付けない。
  リンクが http(s) でないものや Slack の記法を壊す文字を含むものは捨て、見出しは Slack のメンションにならないよう無害化する。
  採点・翻訳には、24 時間以内の未通知の候補 (枠ごとに新しい 20 件まで) の見出しと本文の抜粋 (600 字まで) だけを
  Claude API に送る (ホストや検出の情報は送らない)。IPA のように日付だけ (00:00) の記事は、その日の終わりに公開されたものとして扱う
- sshd は全体の設定 (最初の `Match` より前) だけを読む。`KexAlgorithms` を書いていない場合は OpenSSH の版で判断する (`PQC-LIB`)

## 開発

```sh
cargo test                                   # 実物の鍵・証明書 (tests/fixtures) と openssl s_server で試験する
cargo run -- -c config/local-dev.yaml run --dry-run --pqc   # data_dir を書き換えた設定で一般ユーザーでも動く
cargo run -- probe tls 127.0.0.1:443
```

`tests/fixtures/files/` の鍵は試験用に作ったもの (どこにも使っていない)。

構成:

| ファイル | 内容 |
|---|---|
| `src/scan/files.rs` | ファイルの走査、PEM / DER / OpenSSH の読み取り |
| `src/scan/der.rs` | 鍵の種類・長さ・曲線を読む最小限の DER / SSH 形式の読み取り、OID の表 |
| `src/scan/tls.rs` | `openssl s_client` による TLS の調査 |
| `src/scan/libs.rs` / `confs.rs` | 暗号ライブラリの版、設定ファイル |
| `src/rules.rs` | 資産 → 検出 (規則はここに足す) |
| `src/policy.rs` | ノイズ・受容の分類、通知条件、再通知 |
| `src/store.rs` | 状態 DB (sqlite) |
| `src/pipeline.rs` | 日次の流れ |
| `src/cbom.rs` | CycloneDX 1.6 CBOM の出力 |
| `src/news.rs` | 暗号のニュース (RSS / Atom の取得・選択、Claude API での採点と翻訳) |
| `src/notify/` | 通知 (Slack)。通知先を足すときは `Notifier` を実装して `notify::enabled` に加える |

## ライセンス

[Apache License 2.0](LICENSE) を適用します。
