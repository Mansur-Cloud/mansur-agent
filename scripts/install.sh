#!/bin/sh
# Mansur installer. Short on purpose: read it before running it.
#
#   curl -fsSL https://get.<domain>/install | sh -s -- check            # free server check, installs nothing
#   curl -fsSL https://get.<domain>/install | sudo sh -s -- --token T   # install the agent
#   ... --token T --observe                                              # agent only watches, changes nothing
#
# What it does: detects the CPU architecture, downloads the mansur binary and a pinned
# restic version from GitHub Releases, checks their SHA-256 against the release checksums,
# installs /usr/local/bin/mansur and the systemd unit mansur-agent.service.
# Remove everything with: sudo mansur uninstall
set -eu

MANSUR_API="${MANSUR_API:-https://api.mansurcloud.ru}"
MANSUR_UTM_SOURCE="${MANSUR_UTM_SOURCE:-}"
MANSUR_UTM_MEDIUM="${MANSUR_UTM_MEDIUM:-}"
MANSUR_UTM_CAMPAIGN="${MANSUR_UTM_CAMPAIGN:-}"
MANSUR_ANON_ID="${MANSUR_ANON_ID:-}"
MANSUR_VERSION="${MANSUR_VERSION:-latest}"
MANSUR_REPO="${MANSUR_REPO:-Mansur-Cloud/mansur-agent}"
RESTIC_VERSION="0.18.1"

TOKEN=""
MODE="full"
ACTION="install"
while [ $# -gt 0 ]; do
  case "$1" in
    check) ACTION="check" ;;
    --token) TOKEN="$2"; shift ;;
    --token=*) TOKEN="${1#--token=}" ;;
    --observe) MODE="observe" ;;
    --version) MANSUR_VERSION="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

say() { printf '\033[1m%s\033[0m\n' "$*"; }
die() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "Mansur работает только на Linux."
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "Архитектура $(uname -m) пока не поддерживается." ;;
esac

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "Нужен curl или wget."
fi

sha256() { sha256sum "$1" | cut -d' ' -f1; }

if [ "$MANSUR_VERSION" = "latest" ]; then
  BASE="https://github.com/$MANSUR_REPO/releases/latest/download"
else
  BASE="https://github.com/$MANSUR_REPO/releases/download/v$MANSUR_VERSION"
fi
BASE="${MANSUR_DOWNLOAD_BASE:-$BASE}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say "Скачиваю mansur ($ARCH)..."
fetch "$BASE/mansur_linux_$ARCH.tar.gz" "$TMP/mansur.tar.gz"
fetch "$BASE/checksums.txt" "$TMP/checksums.txt"
want="$(grep " mansur_linux_$ARCH.tar.gz\$" "$TMP/checksums.txt" | cut -d' ' -f1)"
[ -n "$want" ] && [ "$want" = "$(sha256 "$TMP/mansur.tar.gz")" ] || die "Контрольная сумма не совпала, установка остановлена."
tar -xzf "$TMP/mansur.tar.gz" -C "$TMP" mansur

export MANSUR_API MANSUR_UTM_SOURCE MANSUR_UTM_MEDIUM MANSUR_UTM_CAMPAIGN MANSUR_ANON_ID

if [ "$ACTION" = "check" ]; then
  # Free check: run from the temp dir and leave nothing behind.
  "$TMP/mansur" check </dev/tty || true
  exit 0
fi

[ "$(id -u)" = "0" ] || die "Для установки нужен root: добавьте sudo перед sh."

if [ -r /etc/os-release ]; then
  . /etc/os-release
  case "$ID:$VERSION_ID" in
    ubuntu:22.04|ubuntu:24.04|debian:12) ;;
    *) say "Внимание: $PRETTY_NAME официально пока не поддерживается (Ubuntu 22.04/24.04, Debian 12). Продолжаю." ;;
  esac
fi

install -m 0755 "$TMP/mansur" /usr/local/bin/mansur
say "Установлен /usr/local/bin/mansur"

if [ -z "$TOKEN" ]; then
  say "Токен не указан: установлена только утилита проверки. Запустите: mansur check"
  exit 0
fi

# restic of a pinned version, so we never depend on whatever the distro ships (ADR-003).
say "Скачиваю restic $RESTIC_VERSION..."
RBASE="https://github.com/restic/restic/releases/download/v$RESTIC_VERSION"
fetch "$RBASE/restic_${RESTIC_VERSION}_linux_$ARCH.bz2" "$TMP/restic.bz2"
fetch "$RBASE/SHA256SUMS" "$TMP/restic.sums"
want="$(grep " restic_${RESTIC_VERSION}_linux_$ARCH.bz2\$" "$TMP/restic.sums" | cut -d' ' -f1)"
[ -n "$want" ] && [ "$want" = "$(sha256 "$TMP/restic.bz2")" ] || die "Контрольная сумма restic не совпала."
bunzip2 -f "$TMP/restic.bz2"
install -d -m 0755 /usr/local/lib/mansur
install -m 0755 "$TMP/restic" /usr/local/lib/mansur/restic

install -d -m 0700 /etc/mansur /var/lib/mansur
install -d -m 0750 /var/log/mansur

/usr/local/bin/mansur connect --token "$TOKEN" --mode "$MODE" --api "$MANSUR_API"

cat > /etc/systemd/system/mansur-agent.service <<'UNIT'
[Unit]
Description=Mansur agent (backups, checks, auto-restart)
Documentation=https://github.com/Mansur-Cloud/mansur-agent
After=network-online.target docker.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/mansur agent
Restart=always
RestartSec=5
# The agent needs root for Docker, database dumps and the firewall (see README).
User=root
Nice=5
IOSchedulingClass=best-effort
IOSchedulingPriority=7
MemoryMax=300M

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now mansur-agent.service
say "Готово. Агент запущен, дальше всё в Telegram-боте."
say "Журнал команд: /var/log/mansur/audit.log · Удаление: sudo mansur uninstall"
