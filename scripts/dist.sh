#!/bin/sh
# 配布する書庫 (バイナリ・install.sh・設定の例・ライセンス) を作る。jq が要る。
#   sh scripts/dist.sh [出力先]
# バイナリはビルドした環境より古い glibc では動かない。配布用は Rocky Linux 8 で作る (.github/workflows/ci.yml の dist)
set -eu
out=${1:-target/dist}
target=x86_64-unknown-linux-gnu
version=$(cargo metadata --locked --no-deps --format-version 1 | jq -er '.packages[] | select(.name == "cbomops").version')
name=cbomops-v$version-x86_64-linux

cargo build --release --locked --target "$target"

rm -rf "${out:?}/$name"
mkdir -p "$out/$name/config" "$out/$name/systemd"
install -m 0755 "target/$target/release/cbomops" install.sh "$out/$name/"
install -m 0644 README.md LICENSE "$out/$name/"
install -m 0644 config/cbomops.example.yaml config/accepted.example.tsv "$out/$name/config/"
install -m 0644 systemd/cbomops.service systemd/cbomops.timer "$out/$name/systemd/"
sh scripts/licenses.sh > "$out/$name/THIRD-PARTY-LICENSES"
chmod 0644 "$out/$name/THIRD-PARTY-LICENSES"

# 作った人の名前や時刻を書庫に残さない
tar -C "$out" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH:-0}" \
  -cf "$out/$name.tar" "$name"
gzip -nf "$out/$name.tar"
rm -rf "${out:?}/$name"
echo "$out/$name.tar.gz"
