sleep 50
q() { docker exec edge-my-$1-1 sh -c "mysql -u$2 -p$3 $4 -e \"create table t(id int primary key); insert into t values (1),(2),(3);\""; }
q my-random-root ghost gpass ghostdb
q my-rootfile root filerootpw app
q maria-random wp wppass wordpress
q maria-nc nextcloud ncpw nextcloud
docker exec edge-my-bitnami-maria-1 mariadb -uroot -pbitroot bitdb -e "create table t(id int primary key); insert into t values (1),(2);"
docker exec edge-my-percona-1 mysql -uroot -pperc -e "create database shop; create table shop.t(id int primary key); insert into shop.t values (1);"
