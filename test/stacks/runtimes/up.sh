#!/bin/sh
# Containers that Docker does not know: one started with containerd's ctr (as k3s or nerdctl
# would), one with Podman. The agent reads their spec from the OCI bundle either way.
set -eu
S=/run/containerd/containerd.sock
[ -S $S ] || S=/run/docker/containerd/containerd.sock
ctr -a $S -n mansurtest images pull docker.io/library/postgres:16-alpine >/dev/null
ctr -a $S -n mansurtest run -d --env POSTGRES_PASSWORD=pw --env POSTGRES_DB=ctrdb docker.io/library/postgres:16-alpine ctrpg >/dev/null
command -v podman >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman >/dev/null
podman run -d -q --name mansur-podman-valkey -e VALKEY_EXTRA_FLAGS="--requirepass pp" docker.io/valkey/valkey:8-alpine >/dev/null
sleep 10
ctr -a $S -n mansurtest task exec --exec-id seed ctrpg psql -U postgres -d ctrdb -c "create table t(i int); insert into t values (1),(2)" >/dev/null
podman exec mansur-podman-valkey valkey-cli -a pp --no-auth-warning set k v >/dev/null
