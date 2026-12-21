#!/bin/sh
# コンテナの入口。
#   daemon (既定)  毎日 CBOMOPS_RUN_AT (HH:MM、TZ の時刻) に cbomops run を実行し続ける。
#                  CBOMOPS_RUN_ON_START=1 なら起動直後にも 1 回実行する
#   それ以外       cbomops にそのまま渡す (例: run --dry-run / status / findings / test-notify)
set -eu

run_once() {
  cbomops run && return 0
  echo "cbomops run の終了コード: $?" >&2
}

if [ "${1:-daemon}" != daemon ]; then
  exec cbomops "$@"
fi

at=${CBOMOPS_RUN_AT:-04:45}
date -d "today $at" >/dev/null 2>&1 || { echo "CBOMOPS_RUN_AT の書式が不正: $at (例: 04:45)" >&2; exit 2; }
# 設定とホストのマウントを先に確かめる (間違っていれば翌日まで気づかないため)
cbomops targets >/dev/null || exit 2
[ -e "${CBOMOPS_HOST_ROOT:-/host}/etc" ] || echo "警告: ${CBOMOPS_HOST_ROOT:-/host}/etc がない (ホストの / を -v /:/host:ro でマウントする)" >&2
openssl version
if [ "${CBOMOPS_RUN_ON_START:-0}" = 1 ]; then
  run_once
fi
while :; do
  now=$(date +%s)
  next=$(date -d "today $at" +%s)
  [ "$next" -gt "$now" ] || next=$(date -d "tomorrow $at" +%s)
  echo "次回の run: $(date -d "@$next" '+%F %T %Z')"
  sleep $((next - now))
  run_once
done
