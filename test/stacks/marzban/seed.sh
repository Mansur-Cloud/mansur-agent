for i in $(seq 120); do docker exec marzban-mysql-1 mysql -uroot -pPa55w0rd -N -e "select count(*) from information_schema.tables where table_schema='marzban'" 2>/dev/null | grep -qv '^0$' && break; sleep 2; done
sleep 5
docker exec marzban-mysql-1 mysql -uroot -pPa55w0rd -N -e "select count(*) from information_schema.tables where table_schema='marzban'"
docker logs --tail 5 marzban-marzban-1
