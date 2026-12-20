sleep 25
P() { docker exec -e PGPASSWORD=${3:-x} edge-pg-$1-1 psql -h ${4:-/var/run/postgresql} -U $2 -d ${5:-$2} -v ON_ERROR_STOP=1 -qc "$6"; }
docker exec -e PGPASSWORD=apppass edge-pg-bitnami-pg-1 psql -h 127.0.0.1 -U app -d appdb -c "create table t(id int); insert into t select generate_series(1,500);"
docker exec edge-pg-pg-secretfile-1 psql -U bot -d botdb -c "create table t(id int); insert into t select generate_series(1,500);"
docker exec edge-pg-pg-port-1 psql -p 5433 -U postgres -c "create table t(id int); insert into t select generate_series(1,500);"
docker exec edge-pg-pg-port-noenv-1 psql -p 5434 -U postgres -c "create table t(id int); insert into t select generate_series(1,500);"
docker exec edge-pg-postgis-1 psql -U geo -c "create extension if not exists postgis; create table places(id serial, g geometry(Point,4326)); insert into places(g) select ST_SetSRID(ST_MakePoint(g,g),4326) from generate_series(1,500) g;"
docker exec edge-pg-timescale-1 psql -U postgres -d metrics -c "create extension if not exists timescaledb; create table m(ts timestamptz not null, v int); select create_hypertable('m','ts'); insert into m select now()-g*interval '1 min', g from generate_series(1,500) g;"
docker exec edge-pg-pgvector-1 psql -U ai -d rag -c "create extension vector; create table e(id serial, v vector(3)); insert into e(v) select '[1,2,3]' from generate_series(1,500);"
docker exec -e PGPASSWORD=x edge-pg-pg-scram-local-1 psql -U strict -c "create table t(id int); insert into t select generate_series(1,500);"
docker exec edge-pg-pg-bind-1 psql -U postgres -c "create table t(id int); insert into t select generate_series(1,500);"
