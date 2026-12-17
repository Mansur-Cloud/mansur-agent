#!/bin/sh
# Integration test: Postgres in Docker + MinIO (S3) + the agent's backup, restore test and restore.
# Runs in CI on ubuntu-latest (needs root and Docker). Locally: sudo test/integration/run.sh
set -eu
cd "$(dirname "$0")/../.."
RESTIC_VERSION=0.18.1
PG_IMAGE="${PG_IMAGE:-postgres:16-alpine}"
MINIO_IMAGE="${MINIO_IMAGE:-minio/minio:latest}"

cleanup() { docker rm -f mansur-it-db mansur-it-minio >/dev/null 2>&1 || true; }
trap cleanup EXIT

if ! command -v restic >/dev/null; then
  curl -fsSL -o /tmp/restic.bz2 "https://github.com/restic/restic/releases/download/v$RESTIC_VERSION/restic_${RESTIC_VERSION}_linux_amd64.bz2"
  bunzip2 -f /tmp/restic.bz2 && install -m 0755 /tmp/restic /usr/local/bin/restic
fi

docker run -d --name mansur-it-minio -p 127.0.0.1:9000:9000 -e MINIO_ROOT_USER=mansur -e MINIO_ROOT_PASSWORD=mansur-secret \
  "$MINIO_IMAGE" server /data >/dev/null
docker run -d --name mansur-it-db -e POSTGRES_USER=shop -e POSTGRES_PASSWORD=x "$PG_IMAGE" >/dev/null
for i in $(seq 60); do docker exec mansur-it-db psql -U shop -d shop -c 'select 1' >/dev/null 2>&1 && break; sleep 1; done
docker exec mansur-it-db psql -U shop -d shop -qc \
  "create table orders(id serial primary key, total int); insert into orders(total) select g from generate_series(1,1000) g;"
for i in $(seq 30); do curl -fs http://127.0.0.1:9000/minio/health/live >/dev/null && break; sleep 1; done

go test -tags integration -count=1 -v ./test/integration/...
