#!/bin/sh
# 配布するバイナリに組み込む依存のライセンスの文を、1 つにまとめて標準出力に書く。jq が要る。
#   sh scripts/licenses.sh > THIRD-PARTY-LICENSES
set -eu
export LC_ALL=C
target=x86_64-unknown-linux-gnu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cargo tree --locked -e normal --target "$target" --prefix none -f '{p}' > "$tmp/tree.txt"
awk 'NF && $1 != "cbomops" {print $1, $2}' "$tmp/tree.txt" | sort -u > "$tmp/linked.txt"
cargo metadata --locked --format-version 1 --filter-platform "$target" > "$tmp/meta.json"
jq -r --rawfile linked "$tmp/linked.txt" '($linked | split("\n")) as $l
  | .packages[] | select("\(.name) v\(.version)" | IN($l[]))
  | [.name, .version, (.license // "-"), (.manifest_path | rtrimstr("/Cargo.toml"))] | @tsv' \
  "$tmp/meta.json" | sort > "$tmp/crates.tsv"
if [ ! -s "$tmp/linked.txt" ] || [ "$(wc -l < "$tmp/linked.txt")" != "$(wc -l < "$tmp/crates.tsv")" ]; then
  echo "依存の一覧とライセンスの一覧の数が合わない" >&2
  exit 1
fi

cat <<'HEAD'
cbomops のバイナリに組み込まれている第三者のソフトウェアのライセンス。
cbomops 自身と Rust の標準ライブラリ (MIT OR Apache-2.0) には、同梱の LICENSE (Apache-2.0) を適用する。
SQLite はパブリックドメイン (https://www.sqlite.org/copyright.html)。
HEAD

tab=$(printf '\t')
while IFS="$tab" read -r name version license dir; do
  printf '\n================================================================\n%s %s (%s)\n' "$name" "$version" "$license"
  # aws-lc-sys は中に持つ AWS-LC の文も要る
  set -- "$dir"
  if [ "$name" = aws-lc-sys ]; then set -- "$dir" "$dir/aws-lc"; fi
  find "$@" -maxdepth 1 -type f \
    \( -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'unlicense*' \) \
    > "$tmp/found.txt"
  sort "$tmp/found.txt" > "$tmp/files.txt"
  if [ ! -s "$tmp/files.txt" ]; then
    # 文を同梱していないクレートは、Apache-2.0 を選べるときだけ LICENSE で足りる
    case "$license" in
      "MIT/Apache-2.0" | "MIT OR Apache-2.0" | "Apache-2.0 OR MIT" | "Apache-2.0")
        echo "Apache-2.0 を適用する (同梱の LICENSE)" ;;
      *)
        echo "$name $version ($license) のライセンスの文がない" >&2
        exit 1 ;;
    esac
  fi
  while read -r f; do
    printf '\n--- %s\n\n' "${f#"$dir"/}"
    cat "$f"
    echo
  done < "$tmp/files.txt"
done < "$tmp/crates.tsv"
