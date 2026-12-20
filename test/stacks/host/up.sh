#!/bin/sh
# Databases installed on the server itself (apt), the way a VPS without Docker runs them:
#  - PostgreSQL 5432 and a second cluster on a unix socket only (listen_addresses = '');
#  - MariaDB in its own mount namespace, as Ubuntu's mariadb.service (ProtectSystem, ProtectHome);
#  - Redis on a socket only (port 0) with a password only on its command line, in its own mount
#    namespace, as Ubuntu's redis-server.service (PrivateTmp, ProtectSystem=strict).
# Without systemd (a test container) they are started by hand, with unshare for the sandbox.
set -eu
export DEBIAN_FRONTEND=noninteractive
# down.sh purges these packages with their data: never on a machine that had them before
for p in postgresql mariadb-server redis-server; do
  if dpkg -s "$p" >/dev/null 2>&1; then echo "$p уже установлен: стенд host только для одноразовой машины" >&2; exit 1; fi
done
apt-get install -y -qq postgresql mariadb-server redis-server >/dev/null
v=$(ls /usr/lib/postgresql | sort -n | tail -1)
pg_ctlcluster "$v" main start 2>/dev/null || true
pg_createcluster "$v" mansursock >/dev/null
sed -i "s/^#\?listen_addresses.*/listen_addresses = ''/" "/etc/postgresql/$v/mansursock/postgresql.conf"
pg_ctlcluster "$v" mansursock start
port=$(pg_conftool "$v" mansursock show port | awk '{print $3}')
sudo -u postgres psql -q -c "create database shop"
sudo -u postgres psql -q -d shop -c "create table t(i int); insert into t select generate_series(1,1000)"
sudo -u postgres psql -q -p "$port" -c "create database crm"
sudo -u postgres psql -q -p "$port" -d crm -c "create table c(n text); insert into c values ('a'),('b')"
echo keep >/var/lib/postgresql/mansur-keep.txt

mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld
unshare -m --propagation private sh -c 'mount -t tmpfs tmpfs /home && exec setsid /usr/bin/mysqld_safe >/dev/null 2>&1' &
for i in $(seq 30); do mariadb -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done
mariadb -e "create database app; create table app.x(i int); insert into app.x values (1),(2),(3)"

mkdir -p /run/redis && chown redis:redis /run/redis
unshare -m --propagation private sh -c 'mount -t tmpfs tmpfs /tmp && exec setpriv --reuid=redis --regid=redis --init-groups redis-server --port 0 --unixsocket /run/redis/mansur.sock --unixsocketperm 770 --dir /var/lib/redis --daemonize yes --requirepass hostpw'
sleep 1
REDISCLI_AUTH=hostpw redis-cli -s /run/redis/mansur.sock set k v >/dev/null
