#!/bin/sh
# Mansur installer. Short on purpose: read it before running it.
#
#   curl -fsSL https://get.<domain>/install | sh -s -- check            # free server check, installs nothing
#   ... | sh -s -- check --json | --no | --yes | --share                  # flags of `mansur check`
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

say() { printf '\033[1m%s\033[0m\n' "$*" >&2; } # stderr: stdout of check --json stays JSON
die() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

TOKEN=""
MODE="full"
ACTION="install"
CHECK_ARGS="" # known flags of `mansur check`, passed through: check --json, check --no
while [ $# -gt 0 ]; do
  case "$1" in
    check) ACTION="check" ;;
    --token) [ $# -ge 2 ] || die "После --token нужен токен из бота (/connect)."; TOKEN="$2"; shift ;;
    --token=*) TOKEN="${1#--token=}" ;;
    --observe) MODE="observe" ;;
    --version) [ $# -ge 2 ] || die "После --version нужен номер версии."; MANSUR_VERSION="$2"; shift ;;
    --json|--no|--yes|--share)
      [ "$ACTION" = "check" ] || die "Параметр $1 работает только после check: sh -s -- check $1"
      CHECK_ARGS="$CHECK_ARGS $1" ;;
    *) die "Неизвестный параметр: $1" ;;
  esac
  shift
done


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

for tool in tar gzip sha256sum mktemp; do
  command -v "$tool" >/dev/null 2>&1 || die "Нужна утилита $tool. Установите её (например: apt-get install -y $tool) и запустите снова."
done

# Installs a distro package; used only when the server lacks something small (bzip2).
pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$1" >/dev/null 2>&1 ||
      { apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$1" >/dev/null 2>&1; }
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q "$1" >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q "$1" >/dev/null 2>&1
  elif command -v apk >/dev/null 2>&1; then apk add -q "$1" >/dev/null 2>&1
  else return 1
  fi
}

# restic ships as .bz2; minimal images often have no bzip2, so try what is there first.
unbz2() {
  if command -v bunzip2 >/dev/null 2>&1; then bunzip2 -f "$1"
  elif command -v bzip2 >/dev/null 2>&1; then bzip2 -df "$1"
  elif command -v busybox >/dev/null 2>&1 && busybox bunzip2 -f "$1" 2>/dev/null; then :
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import bz2,shutil,sys; shutil.copyfileobj(bz2.open(sys.argv[1]), open(sys.argv[1][:-4], "wb"))' "$1" && rm -f "$1"
  else
    say "Ставлю bzip2, чтобы распаковать restic..."
    pkg_install bzip2 && bzip2 -df "$1"
  fi
}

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
  # Free check: run from the temp dir. The only trace is a random 16-hex anon id
  # (/var/lib/mansur/anon_id or ~/.config/mansur/anon_id) that links the check to the bot
  # link it prints; nothing is sent without consent (check.AnonID).
  # curl | sh takes stdin, so questions go to the terminal; without one (CI, ssh without -t)
  # we do not ask and send nothing.
  # shellcheck disable=SC2086 # CHECK_ARGS holds only the fixed flags matched above
  if (: </dev/tty) 2>/dev/null; then
    "$TMP/mansur" check $CHECK_ARGS </dev/tty || true
  else
    case " $CHECK_ARGS " in *" --yes "*|*" --share "*) ;; *) CHECK_ARGS="$CHECK_ARGS --no" ;; esac
    "$TMP/mansur" check $CHECK_ARGS </dev/null || true
  fi
  exit 0
fi

[ "$(id -u)" = "0" ] || die "Для установки нужен root: добавьте sudo перед sh."
command -v systemctl >/dev/null 2>&1 || die "Нужен systemd: агент работает как служба systemd."

if [ -r /etc/os-release ]; then
  . /etc/os-release
  case "$ID:$VERSION_ID" in
    ubuntu:22.04|ubuntu:24.04|debian:12|debian:13) ;;
    *) say "Внимание: $PRETTY_NAME официально пока не поддерживается (Ubuntu 22.04/24.04, Debian 12/13). Продолжаю." ;;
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
unbz2 "$TMP/restic.bz2" && [ -s "$TMP/restic" ] || die "Не удалось распаковать restic: установите bzip2 (apt-get install -y bzip2) и запустите снова."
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
systemctl enable mansur-agent.service >/dev/null 2>&1
# restart, not just start: on a reinstall the running agent still holds the old, revoked key.
systemctl restart mansur-agent.service
say "Готово. Агент запущен, дальше всё в Telegram-боте."
say "Журнал команд: /var/log/mansur/audit.log · Удаление: sudo mansur uninstall"
