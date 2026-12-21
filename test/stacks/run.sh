#!/bin/sh
# The agent against databases set up the way real projects set them up (remnawave, Marzban,
# n8n, Ghost, WordPress, Immich, Supabase, Vaultwarden, Uptime Kuma, bitnami images, secrets in *_FILE, ...):
# discovery, dump, backup with the quick check, full restore test. Before a release, not in CI:
# it pulls about 10 GB of images.
#
#   sudo test/stacks/run.sh              all compose stacks
#   sudo test/stacks/run.sh edge-pg      one stack
#   sudo test/stacks/run.sh host runtimes   databases on the host (apt) and in containerd /
#                                        Podman without Docker: only on a throwaway machine,
#                                        they install packages and purge them afterwards
#
# Each stack is a docker compose project in its own folder with an optional seed.sh, or an
# up.sh / down.sh pair. It runs under /opt/mansur-stacks (/tmp is never backed up, so it
# cannot stand in for a server) and is removed with its volumes afterwards. The restic
# repository is a temp dir.
set -u
cd "$(dirname "$0")"
here=$(pwd)
work=/opt/mansur-stacks
stacks="${*:-remnawave marzban edge-pg edge-my edge-mongo edge-redis apps1 apps2 sqlite-apps}"
command -v restic >/dev/null || { echo "нужен restic (test/integration/run.sh ставит его)"; exit 1; }
failed=""
for s in $stacks; do
  echo "=== $s"
  rm -rf "$work/$s"; mkdir -p "$work"; cp -r "$here/$s" "$work/$s"
  if [ -f "$work/$s/up.sh" ]; then
    up() { (cd "$work/$s" && sh up.sh); }; down() { (cd "$work/$s" && sh down.sh); }
  else
    up() { (cd "$work/$s" && docker compose -p "$s" up -d --quiet-pull); }
    down() { (cd "$work/$s" && docker compose -p "$s" down -v --remove-orphans >/dev/null 2>&1); }
  fi
  if ! up; then
    failed="$failed $s"; down; rm -rf "${work:?}/$s"; continue
  fi
  if [ -f "$work/$s/seed.sh" ]; then (cd "$work/$s" && timeout 600 sh seed.sh) >"$work/$s.seed.log" 2>&1; fi
  if ! (cd "$here/../.." && STACK="$s" STACK_DIR="$work/$s" CGO_ENABLED=0 go test -tags stacks -count=1 -timeout 60m ./test/stacks/ -v) >"$work/$s.log" 2>&1; then
    failed="$failed $s"
  fi
  sed -n '/RESULT/,/^}/p;/stack_test.go/p' "$work/$s.log"
  down
  rm -rf "$work/$s" "$work/$s.seed.log" "$work/$s.log"
done
rmdir "$work" 2>/dev/null || true
[ -z "$failed" ] || { echo "не прошли:$failed"; exit 1; }
