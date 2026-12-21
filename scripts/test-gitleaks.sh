#!/bin/sh
# 既知の試験鍵を新しい場所に追加したら必ず検出する。
set -eu
root=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp .gitleaks.toml .gitleaksignore "$tmp/"
mkdir -p "$tmp/tests/fixtures/files"
cp tests/fixtures/files/ed25519.key "$tmp/tests/fixtures/files/unexpected.key"
cd "$tmp"
git init -q
git add tests
git -c user.name=test -c user.email=test@example.invalid commit -qm test
result=0
"${GITLEAKS_BIN:-$root/gitleaks}" git --redact --no-banner --exit-code 42 . || result=$?
test "$result" = 42
