sleep 120
for c in n8n-db:n8nadmin:n8n gitea-db:gitea:gitea; do n=${c%%:*}; r=${c#*:}; u=${r%%:*}; d=${r#*:}; echo $n $(docker exec apps1-$n-1 psql -U $u -d $d -Atc "select count(*) from pg_tables where schemaname='public'"); done
echo ghost $(docker exec apps1-ghost-db-1 mysql -uroot -pexample -N -e "select count(*) from information_schema.tables where table_schema='ghost'" 2>/dev/null)
