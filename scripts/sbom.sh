#!/bin/sh
# cbomops 自身の SBOM (依存) と CBOM (使う暗号) を CycloneDX 1.6 で作る。cargo-cyclonedx と jq が要る。
#   sh scripts/sbom.sh [出力先]
set -eu
export LC_ALL=C # sort と comm の並びを揃える
out=${1:-target/sbom}
target=x86_64-unknown-linux-gnu
mkdir -p "$out"

# 出力先を選べず Cargo.toml の隣に書くので、作ってから移す
cargo cyclonedx --format json --spec-version 1.6 --target "$target" --override-filename cbomops.sbom
mv cbomops.sbom.json "$out/cbomops.sbom.json"

cargo tree --locked -e normal --target "$target" --prefix none -f '{p}' > "$out/tree.txt"
cargo run -q --locked --example self_cbom < "$out/tree.txt" > "$out/cbomops.cbom.json"

# 実際に組み込む依存が SBOM から漏れていないか (cbomops 自身は metadata 側にある)
jq -r '.components[] | "\(.name) v\(.version)"' "$out/cbomops.sbom.json" | sort -u > "$out/listed.txt"
awk 'NF && $1 != "cbomops" {print $1, $2}' "$out/tree.txt" | sort -u > "$out/linked.txt"
missing=$(comm -13 "$out/listed.txt" "$out/linked.txt")
rm "$out/tree.txt" "$out/listed.txt" "$out/linked.txt"
if [ -n "$missing" ]; then
  echo "SBOM にない依存がある:" "$missing" >&2
  exit 1
fi
