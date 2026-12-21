#!/bin/sh
# Integration test: Postgres in Docker + a restic REST server + the agent's backup, restore test and restore.
# Runs in CI on ubuntu-latest (needs root and Docker). Locally: sudo test/integration/run.sh
#
# Storage: restic rest-server in append-only mode, built from source. MinIO is no longer
# published as a Docker image, and the S3 path of restic is restic's own code; set
# MANSUR_IT_REPO=s3:https://... with AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY to run against real S3.
set -eu
cd "$(dirname "$0")/../.."
RESTIC_VERSION=0.18.1
REST_SERVER_VERSION=v0.15.0
PG_IMAGE="${PG_IMAGE:-postgres:16-alpine}"
WORK="$(mktemp -d)"

cleanup() {
  docker rm -f mansur-it-db >/dev/null 2>&1 || true
  [ -n "${REST_PID:-}" ] && kill "$REST_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

if ! command -v restic >/dev/null; then
  curl -fsSL -o /tmp/restic.bz2 "https://github.com/restic/restic/releases/download/v$RESTIC_VERSION/restic_${RESTIC_VERSION}_linux_amd64.bz2"
  bunzip2 -f /tmp/restic.bz2 && install -m 0755 /tmp/restic /usr/local/bin/restic
fi

if [ -z "${MANSUR_IT_REPO:-}" ]; then
  GOBIN="$WORK/bin" go install "github.com/restic/rest-server/cmd/rest-server@$REST_SERVER_VERSION"
  "$WORK/bin/rest-server" --path "$WORK/repo" --listen 127.0.0.1:8000 --no-auth --append-only >"$WORK/rest.log" 2>&1 &
  REST_PID=$!
  export MANSUR_IT_REPO="rest:http://127.0.0.1:8000/it"
fi

docker run -d --name mansur-it-db -e POSTGRES_USER=shop -e POSTGRES_PASSWORD=x "$PG_IMAGE" >/dev/null
# over TCP: the image's init server listens only on the socket and then shuts down, so a
# socket check can pass a moment before "the database system is shutting down" (CI, 2026-12-20)
for i in $(seq 60); do docker exec -e PGPASSWORD=x mansur-it-db psql -h 127.0.0.1 -U shop -d shop -c 'select 1' >/dev/null 2>&1 && break; sleep 1; done
docker exec mansur-it-db psql -U shop -d shop -qc \
  "create table orders(id serial primary key, total int); insert into orders(total) select g from generate_series(1,1000) g;"
docker exec mansur-it-db psql -U shop -d shop -qc "create database analytics"
docker exec mansur-it-db psql -U shop -d analytics -qc "create table visits(id serial primary key); insert into visits default values;"

# static, as releases: the agent runs its own binary inside the containers (nsexec.go)
CGO_ENABLED=0 go test -tags integration -count=1 -v ./test/integration/...
