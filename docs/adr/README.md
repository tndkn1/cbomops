# 設計判断の記録 (ADR)

cbomops で下した設計上の判断を、1 件 1 ファイルで残す。コードや README を読めば「何をしているか」は分かるが、
「なぜそうしたか」「何を捨てたか」は残らないので、それをここに書く。

## いつ書くか

次のどれかに当たる変更をするときは、同じコミットで ADR を足す (または既存の ADR を置き換える)。

- 依存クレート・外部コマンドを足す、外す、別のものに替える
- 運用の形 (分割スキャン・状態 DB・通知の再送と解消・受容リスト・低負荷) を変える、または sbom-ops と違う形にする
- 検出の同一性、状態 DB のスキーマ、CBOM の出力形式、通知の文言・並びの方針を変える
- 秘密鍵・秘密情報の扱いを変える
- 規則の重大度や分類の考え方を変える (個々の規則の追加だけなら不要)
- 対応する OS・ディストリ・openssl の版の範囲を変える
- あとから「なぜこうなっているのか」と聞かれそうな、他の案と比べて選んだもの

迷ったら書く。数行で足りる。

## 書き方

1. [template.md](template.md) を `NNNN-短い名前.md` に写す (番号は 4 桁の連番。欠番にしない)
2. 状態は `提案` → `採用`。後で覆すときは元の ADR を消さずに状態を `廃止 (NNNN で置き換え)` にし、新しい ADR を足す
3. 採用した ADR の本文は書き換えない (誤字と、置き換えの注記だけは直してよい)
4. 下の一覧に 1 行足す

あとから過去の判断を書き起こしたものは、日付の横に「(遡って記録)」と付ける。

## 一覧

| 番号 | 題 | 状態 |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | 設計判断を ADR として残す | 採用 |
| [0002](0002-rust-single-binary-sbom-ops-shape.md) | Rust の単一バイナリで、運用の形は sbom-ops に合わせる | 採用 |
| [0003](0003-private-key-metadata-only.md) | 秘密鍵は種類・長さ・曲線・パーミッションだけを読む | 採用 |
| [0004](0004-tls-probe-with-openssl-s-client.md) | TLS の調査は openssl s_client で行い、既定でシステムの暗号ポリシーを外す | 採用 |
| [0005](0005-pqc-weekly-readiness-summary.md) | PQC の検出は既定で週 1 回の準備度の要約にする | 採用 |
| [0006](0006-least-privilege-dac-read-search.md) | 実行時の権限は CAP_DAC_READ_SEARCH だけにする | 採用 |
| [0007](0007-pin-supply-chain-and-scan-in-ci.md) | Actions とベースイメージを固定し、CI で依存の脆弱性と秘密を検査する | 採用 |
| [0008](0008-scan-failure-exit-code.md) | スキャンの失敗を通知し、終了コード 3 で知らせる | 採用 |
| [0009](0009-persist-pending-resolved-notices.md) | 解消の通知を送れたかを状態 DB に残し、届くまで送り直す | 採用 |
| [0010](0010-crypto-news-rss-and-claude-translation.md) | 暗号のニュースを RSS / Atom から取り、Claude API で日本語にして通知に添える | 廃止 (0011 で置き換え) |
| [0011](0011-news-24h-priority-and-japan.md) | ニュースは直近 24 時間の記事を Claude で採点し、海外と日本の枠で優先度の高いものを載せる | 採用 |
| [0012](0012-public-data.md) | 公開するソースと運用データを分ける | 採用 |
| [0013](0013-public-release.md) | 公開版を独立した履歴で配布する | 採用 |
| [0014](0014-home-scan-daily-by-default.md) | ホームのスキャンも既定で毎日にする | 採用 |
| [0015](0015-sbom-and-self-cbom-in-ci.md) | CI で SBOM と cbomops 自身の CBOM を作る | 採用 |
| [0016](0016-release-binary-from-tag-as-draft.md) | タグからバイナリのリリースを下書きで作り、公開は人が行う | 採用 |
| [0017](0017-versioning-by-update-impact.md) | 版は SemVer の形で、更新の影響の大きさで決める | 採用 |
