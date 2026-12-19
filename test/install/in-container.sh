#!/bin/sh
# Runs scripts/install.sh inside a bare distro container (see .github/workflows/install-matrix.yml).
# Containers have no systemd and no Mansur API, so systemctl is faked and enrollment is
# expected to fail: we check everything up to it (download, checksums, restic unpacking).
set -eu
. /etc/os-release
echo "== $PRETTY_NAME"
if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
  # Real servers almost always have curl; bare images do not. Nothing else is preinstalled.
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates >/dev/null
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q curl >/dev/null
  elif command -v yum >/dev/null 2>&1; then yum install -y -q curl >/dev/null
  elif command -v apk >/dev/null 2>&1; then apk add -q curl
  fi
fi
echo "bzip2: $(command -v bzip2 || echo нет), python3: $(command -v python3 || echo нет)"
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/systemctl && chmod +x /usr/local/bin/systemctl
out="$(MANSUR_API=http://127.0.0.1:9 sh /src/scripts/install.sh --token mt_test 2>&1)" || true
echo "$out"
echo "$out" | grep -q 'регистрация не удалась' || { echo "FAIL: установка не дошла до регистрации"; exit 1; }
/usr/local/bin/mansur version
/usr/local/lib/mansur/restic version
echo "OK"
