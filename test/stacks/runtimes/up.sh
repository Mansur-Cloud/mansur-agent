#!/bin/sh
# Containers that Docker does not know: one started with containerd's ctr (as k3s or nerdctl
# would), one with Podman, one with rootless Podman (its own user namespace, uids mapped).
# The agent reads their spec from the OCI bundle either way. Creates the user mansur-rl.
set -eu
S=/run/containerd/containerd.sock
[ -S $S ] || S=/run/docker/containerd/containerd.sock
ctr -a $S -n mansurtest images pull docker.io/library/postgres:16-alpine >/dev/null
ctr -a $S -n mansurtest run -d --env POSTGRES_PASSWORD=pw --env POSTGRES_DB=ctrdb docker.io/library/postgres:16-alpine ctrpg >/dev/null
command -v podman >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman >/dev/null
podman run -d -q --name mansur-podman-valkey -e VALKEY_EXTRA_FLAGS="--requirepass pp" docker.io/valkey/valkey:8-alpine >/dev/null
id mansur-rl >/dev/null 2>&1 || useradd -m mansur-rl
grep -q '^mansur-rl:' /etc/subuid || echo 'mansur-rl:300000:65536' >>/etc/subuid
grep -q '^mansur-rl:' /etc/subgid || echo 'mansur-rl:300000:65536' >>/etc/subgid
# no network: rootless networking needs /dev/net/tun, a test machine may lack it
(cd /tmp && sudo -u mansur-rl -H podman run -d -q --network none --name mansur-rootless-pg -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=rldb docker.io/library/postgres:16-alpine) >/dev/null 2>&1
sleep 10
(cd /tmp && sudo -u mansur-rl -H podman exec mansur-rootless-pg psql -U postgres -d rldb -c "create table t(i int); insert into t values (1)") >/dev/null
ctr -a $S -n mansurtest task exec --exec-id seed ctrpg psql -U postgres -d ctrdb -c "create table t(i int); insert into t values (1),(2)" >/dev/null
podman exec mansur-podman-valkey valkey-cli -a pp --no-auth-warning set k v >/dev/null
