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
rm "$out/tree.txt" "$out/listed.txt"
if [ -n "$missing" ]; then
  echo "SBOM にない依存がある:" "$missing" >&2
  exit 1
fi

# クレートの中のソースから静的に組み込む C のライブラリは、cargo-cyclonedx がクレート名でしか載せない。
# 上流の名前と版で脆弱性と照合できるように、組み込むソースのヘッダーから版を読んで足す

# add_c_lib クレート ヘッダー 版のマクロ 名前 purl(版の手前まで) [cpe の「vendor:product」]
add_c_lib() {
  dir=$(jq -er --arg c "$1" '[.[] | select(.name == $c)] | if length == 1 then .[0].dir else empty end' "$out/linked.json") || {
    echo "$1 が依存に 1 つだけある形ではない" >&2
    exit 1
  }
  ver=$(sed -n "s/^#define $3[[:space:]]*\"\([0-9][0-9.]*\)\".*/\1/p" "$dir/$2")
  if [ -z "$ver" ]; then
    echo "$1 の $2 から $4 の版を読めない" >&2
    exit 1
  fi
  jq -e --arg c "$1" --arg name "$4" --arg ver "$ver" --arg purl "$5$ver" --arg cpe "${6:-}" '
    ([.components[] | select(.name == $c)["bom-ref"]] | if length == 1 then .[0] else error("\($c) が SBOM に 1 つではない") end) as $ref
    | .components += [{type: "library", "bom-ref": $purl, name: $name, version: $ver, purl: $purl,
        description: "\($c) がソースから静的に組み込む"}
        + if $cpe == "" then {} else {cpe: "cpe:2.3:a:\($cpe):\($ver):*:*:*:*:*:*:*"} end]
    | .dependencies = [.dependencies[] | if .ref == $ref then .dependsOn = ((.dependsOn // []) + [$purl]) else . end]
        + [{ref: $purl}]
    | if any(.dependencies[]; .ref == $ref and (.dependsOn | index($purl))) then . else error("\($c) の依存関係がない") end
  ' "$out/cbomops.sbom.json" > "$out/sbom.tmp"
  mv "$out/sbom.tmp" "$out/cbomops.sbom.json"
}

# 外のライブラリとつなぐクレートは Cargo.toml に links を持つ。実際に組み込むものだけを残す
cargo metadata --locked --format-version 1 --filter-platform "$target" |
  jq --rawfile linked "$out/linked.txt" '($linked | split("\n")) as $l
    | [.packages[] | select(.links and ("\(.name) v\(.version)" | IN($l[])))
       | {name, dir: (.manifest_path | rtrimstr("/Cargo.toml"))}]' > "$out/linked.json"

# aws-lc-rs は aws-lc-sys の窓口で、自分では C を持たない
unknown=$(jq -r '.[].name | select(IN("aws-lc-rs", "aws-lc-sys", "libsqlite3-sys") | not)' "$out/linked.json")
if [ -n "$unknown" ]; then
  echo "C のライブラリを組み込むかもしれない未分類の依存がある。scripts/sbom.sh に足す:" "$unknown" >&2
  exit 1
fi
add_c_lib libsqlite3-sys sqlite3/sqlite3.h SQLITE_VERSION sqlite pkg:generic/sqlite@ sqlite:sqlite
add_c_lib aws-lc-sys aws-lc/include/openssl/base.h AWSLC_VERSION_NUMBER_STRING aws-lc pkg:github/aws/aws-lc@v
rm "$out/linked.txt" "$out/linked.json"
