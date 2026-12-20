sleep 10
docker exec edge-redis-redis-shpass-1 redis-cli -a rp --no-auth-warning set k v
docker exec edge-redis-bitnami-redis-1 redis-cli -a brp --no-auth-warning set k v
docker exec edge-redis-keydb-1 keydb-cli -a kp set k v
docker exec edge-redis-redis-stack-1 redis-cli set k v
docker exec edge-redis-redis-aof-1 redis-cli set k v
# a RedisJSON value: a bare redis-server cannot load it, the check must not call that broken
docker exec edge-redis-redis-stack-1 redis-cli JSON.SET doc '$' '{"a":1}'
docker exec edge-redis-redis-acl-1 redis-cli --user backup --pass bkp --no-auth-warning set k v
