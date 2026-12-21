for i in $(seq 90); do docker exec remnawave-db psql -U postgres -Atc "select count(*) from pg_tables where schemaname='public'" 2>/dev/null | grep -qv '^0$' && break; sleep 2; done
sleep 20
docker exec remnawave-db psql -U postgres -Atc "select count(*) from pg_tables where schemaname='public'"
docker exec remnawave-redis valkey-cli -s /var/run/valkey/valkey.sock dbsize
