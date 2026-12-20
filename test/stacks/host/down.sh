#!/bin/sh
# Stops what up.sh started and removes the packages with their data.
v=$(ls /usr/lib/postgresql 2>/dev/null | sort -n | tail -1)
REDISCLI_AUTH=hostpw redis-cli -s /run/redis/mansur.sock shutdown nosave >/dev/null 2>&1
mariadb-admin shutdown >/dev/null 2>&1
[ -n "$v" ] && { pg_dropcluster --stop "$v" mansursock; pg_ctlcluster "$v" main stop; } >/dev/null 2>&1
DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq 'postgresql*' 'mariadb*' mysql-common redis-server redis-tools >/dev/null 2>&1
rm -rf /var/lib/postgresql /var/lib/mysql /var/lib/redis /etc/postgresql /etc/mysql /etc/redis /run/redis /run/mysqld
