#!/bin/sh
S=/run/containerd/containerd.sock
[ -S $S ] || S=/run/docker/containerd/containerd.sock
ctr -a $S -n mansurtest task kill -s KILL ctrpg >/dev/null 2>&1; sleep 2
ctr -a $S -n mansurtest task rm ctrpg >/dev/null 2>&1
ctr -a $S -n mansurtest containers rm ctrpg >/dev/null 2>&1
ctr -a $S -n mansurtest images rm docker.io/library/postgres:16-alpine >/dev/null 2>&1
podman rm -f -v mansur-podman-valkey >/dev/null 2>&1
podman rmi docker.io/valkey/valkey:8-alpine >/dev/null 2>&1
ctr -a $S namespaces rm mansurtest >/dev/null 2>&1 || true
