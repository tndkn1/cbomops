# 0006. 実行時の権限は CAP_DAC_READ_SEARCH だけにする

- 状態: 採用
- 日付: 2026-12-20

## 背景

ホスト全体の証明書・鍵を調べるため、cbomops は root で動く (systemd のサービス、コンテナの中の root)。
これまで systemd では ProtectSystem などで書ける場所を絞っていたが、capability は全て持っていた。
コンテナも既定の capability のままだった。cbomops が乗っ取られたとき、ホストに対してできることが多すぎる。

cbomops が実際にしているのは、他のユーザーのファイルとディレクトリを読むこと、root 所有の data_dir に書くこと、
TLS で接続すること、nice / ionice を下げることで、権限が要るのは最初のものだけ。

## 決定

- systemd: `CapabilityBoundingSet=CAP_DAC_READ_SEARCH` にし、システムコール (`@system-service`)・アドレスファミリ
  (inet / unix)・名前空間・W+X のメモリ・デバイスなども制限する
- コンテナ: `--cap-drop ALL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges` で動かす (compose と README の例)
- 新しい機能で他の権限が要るときは、この ADR を置き換えてから足す

## 検討した他の案

- root 以外のユーザーで動かす: 他のユーザーの `~/.ssh` や root しか読めない鍵を調べられない
- CAP_DAC_OVERRIDE も残す: 書き込みは root 所有の data_dir だけなので要らない

## 結果

- systemd-analyze security --offline の評価は 7.9 (EXPOSED) から 2.3 (OK)
- コンテナでは、ホストの /etc・/root・/home/<ユーザー>/.ssh などで既定の capability と同じ件数の資産を見つけることを確かめた。
  全て外すと他のユーザーのファイルを読めない
- systemd の capability と名前空間の制限は、root の systemd で実際に動かして確かめる必要がある
  (seccomp による制限は systemd-run --user で確かめた)
