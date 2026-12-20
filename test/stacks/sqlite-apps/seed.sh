# vaultwarden and uptime-kuma create their databases on the first start
for i in $(seq 1 60); do
  [ -s vw/db.sqlite3 ] && docker exec sqlite-apps-uptime-kuma-1 test -s /app/data/kuma.db && break
  sleep 2
done
ls -la vw live
