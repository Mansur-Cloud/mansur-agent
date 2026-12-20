sleep 60
docker exec apps2-plausible_db-1 psql -U postgres -c "create table t(id int); insert into t select generate_series(1,100);"
docker exec apps2-immich-db-1 psql -U postgres -d immich -c "create extension if not exists vchord cascade; create table smart_search(id serial, embedding vector(3)); insert into smart_search(embedding) select '[1,2,3]' from generate_series(1,100); create index on smart_search using vchordrq (embedding vector_l2_ops);"
docker exec apps2-supabase-db-1 sh -c "PGPASSWORD=your-super-secret psql -h 127.0.0.1 -U postgres -c 'create table public.todos(id serial primary key, t text); insert into public.todos(t) select g::text from generate_series(1,100) g;'"
docker exec apps2-supabase-db-1 sh -c "PGPASSWORD=your-super-secret psql -h 127.0.0.1 -U postgres -Atc 'select count(*) from pg_namespace'"
docker exec apps2-immich-redis-1 valkey-cli set k v
docker exec apps2-wordpress-db-1 mariadb -uwp -pwp wordpress -e "create table wp_posts(id int primary key); insert into wp_posts values (1);"
