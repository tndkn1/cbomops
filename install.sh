#!/bin/sh
# cbomops をこのホストに入れる (再実行で更新。設定は残す)。
#   sudo ./install.sh                 # target/release/cbomops があれば使い、なければ cargo でビルドする
#   sudo ./install.sh path/to/cbomops # ビルド済みのバイナリを使う
set -eu
cd "$(dirname "$0")"

[ "$(id -u)" = 0 ] || { echo "root で実行する (sudo ./install.sh)" >&2; exit 1; }

bin=${1:-}
if [ -z "$bin" ]; then
  if [ -x target/release/cbomops ]; then
    bin=target/release/cbomops
  elif command -v cargo >/dev/null 2>&1; then
    echo "cargo build --release ..."
    # root の cargo がなければ、リポジトリの持ち主でビルドする
    owner=$(stat -c %U .)
    if [ "$owner" != root ] && command -v sudo >/dev/null 2>&1; then
      sudo -u "$owner" -H sh -c 'cargo build --release --locked'
    else
      cargo build --release --locked
    fi
    bin=target/release/cbomops
  else
    echo "バイナリがない。cargo build --release してから実行するか、ビルド済みのバイナリを引数に渡す" >&2
    exit 1
  fi
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "警告: openssl が PATH にない。TLS の調査 (type: tls / tls-listening) が動かない" >&2
fi

install -d -m 0755 /opt/cbomops /etc/cbomops
install -d -m 0700 /var/lib/cbomops
install -m 0755 "$bin" /opt/cbomops/cbomops
ln -sf /opt/cbomops/cbomops /usr/local/bin/cbomops
install -m 0644 README.md /opt/cbomops/README.md
install -m 0644 config/cbomops.example.yaml /opt/cbomops/config.example.yaml

[ -e /etc/cbomops/config.yaml ] || install -m 0640 config/cbomops.example.yaml /etc/cbomops/config.yaml
[ -e /etc/cbomops/accepted.tsv ] || install -m 0640 config/accepted.example.tsv /etc/cbomops/accepted.tsv
if [ ! -e /etc/cbomops/secrets.env ]; then
  umask 077
  printf '# Slack Incoming Webhook\nSLACK_WEBHOOK_URL=\n' > /etc/cbomops/secrets.env
fi
chmod 0600 /etc/cbomops/secrets.env

install -m 0644 systemd/cbomops.service systemd/cbomops.timer /etc/systemd/system/
systemctl daemon-reload

/usr/local/bin/cbomops --version
/usr/local/bin/cbomops targets >/dev/null && echo "設定: OK (/etc/cbomops/config.yaml)"
cat <<'MSG'

次の手順:
  sudoedit /etc/cbomops/config.yaml    # targets と notify を確認
  sudoedit /etc/cbomops/secrets.env    # SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
  sudo cbomops test-notify             # Slack に届くか
  sudo cbomops run --dry-run --pqc     # 初回スキャン。通知は送らず内容を表示
  sudo systemctl enable --now cbomops.timer   # 毎日 04:45
MSG
