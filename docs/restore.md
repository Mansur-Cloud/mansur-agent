# Восстановление из бэкапа вручную

Проще всего восстанавливать через бота: `/restore` разворачивает выбранную копию **рядом**
с текущими данными, ничего не перезаписывая. Эта страница нужна, если бот недоступен, если
нужно что-то нестандартное или просто хочется убедиться, что бэкапы ваши и читаются без нас.

Все команды выполняются на сервере от root. `mansur backup restic …` запускает restic
с ключами агента, поэтому адрес хранилища, ключи доступа к нему и ключ шифрования не нужно
вводить руками, и они не попадают в историю команд.

## 1. Найти копию

```sh
sudo mansur backup restic snapshots                 # список копий, новые внизу
sudo mansur backup restic ls latest | less          # что лежит в последней
```

Вместо `latest` можно указать id копии из первого столбца, например `a4b10019`.

## 2. Вернуть файлы

```sh
sudo mansur backup restic restore latest --target /root/restore --include /var/www/site
```

Файлы окажутся в `/root/restore/var/www/site`. Сравните и скопируйте нужное на место:

```sh
diff -r /root/restore/var/www/site /var/www/site
cp -a /root/restore/var/www/site/uploads/. /var/www/site/uploads/
```

## 3. Вернуть базу данных

Дампы баз лежат в копии в `/var/lib/mansur/dumps/`. Имя файла:
`<тип>__<контейнер или hostПОРТ>__<база>.<расширение>`, где все символы, кроме латинских
букв и цифр, заменены на `_`. Например, база `shop` контейнера `shop-db` лежит в
`postgres__shop_db__shop.pgdump`, а MySQL на самом сервере в `mysql__host3306.sql`.
Точные имена покажет `ls`:

```sh
sudo mansur backup restic restore latest --target /root/restore --include /var/lib/mansur/dumps
D=/root/restore/var/lib/mansur/dumps
ls $D
```

Команды ниже используют `$D` и имена из примера: подставьте свои из вывода `ls`.

Каталог восстанавливается с правами `0700`, как на сервере, поэтому другой пользователь
(например `postgres`) прочитать файл напрямую не сможет. Отдавайте дамп **через stdin**
(`< файл`), как в командах ниже, тогда его читает root.

Безопаснее восстанавливать в **новую** базу, проверить её и только потом переключать
приложение.

**PostgreSQL в Docker:**
```sh
docker exec -i shop-db createdb -U shop shop_restored
docker exec -i shop-db pg_restore -U shop -d shop_restored --no-owner < $D/postgres__shop_db__shop.pgdump
```

**PostgreSQL на самом сервере (не в Docker):**
```sh
sudo -u postgres createdb shop_restored
sudo -u postgres pg_restore -d shop_restored --no-owner < $D/postgres__host5432__shop.pgdump
```

**MySQL / MariaDB.** Дамп содержит все базы и сам создаёт их, поэтому он **перезапишет**
текущие. Сначала сделайте свежий бэкап или поднимите отдельный контейнер для проверки.
```sh
# в Docker (пароль root берётся из переменной контейнера)
docker exec -i shop-mysql sh -c 'exec mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"' < $D/mysql__shop_mysql.sql
# на самом сервере
sudo mysql < $D/mysql__host3306.sql
```
Для MySQL замените `mariadb` на `mysql` и `MARIADB_ROOT_PASSWORD` на `MYSQL_ROOT_PASSWORD`.

**Redis.** Дамп `.rdb` подменяет всю базу Redis целиком.
```sh
# в Docker
docker exec shop-redis redis-cli CONFIG GET dir         # куда класть, обычно /data
docker stop shop-redis
docker cp $D/redis__shop_redis.rdb shop-redis:/data/dump.rdb
docker start shop-redis
# на самом сервере (Debian/Ubuntu: каталог /var/lib/redis)
systemctl stop redis-server
cp $D/redis__host6379.rdb /var/lib/redis/dump.rdb && chown redis:redis /var/lib/redis/dump.rdb
systemctl start redis-server
```
Если в Redis включён `appendonly yes`, при старте он прочитает AOF, а не `dump.rdb`.
Тогда на время восстановления выключите `appendonly`, а после запуска включите снова.

**MongoDB:**
```sh
docker exec -i shop-mongo mongorestore --archive --gzip --drop < $D/mongo__shop_mongo.archive.gz
```

**SQLite** (3x-ui, Marzban, Vaultwarden и другие). Сам файл базы лежит в копии на своём
месте, а рядом агент сохраняет согласованную копию, снятую через SQLite:
`/var/lib/mansur/dumps/sqlite/<путь к файлу>`. Берите её: файл, скопированный, пока
приложение писало, может оказаться повреждённым. Бот при восстановлении сам кладёт
согласованную копию на место исходного файла.
```sh
sudo mansur backup restic restore latest --target /root/restore --include /etc/x-ui --include /var/lib/mansur/dumps/sqlite/etc/x-ui
cp /root/restore/var/lib/mansur/dumps/sqlite/etc/x-ui/x-ui.db /root/restore/etc/x-ui/x-ui.db
rm -f /root/restore/etc/x-ui/x-ui.db-wal /root/restore/etc/x-ui/x-ui.db-shm
```
Дальше остановите приложение, верните файл на место и запустите приложение снова.

## 4. Если сервера больше нет

Понадобятся две вещи:

1. **Ключ шифрования.** Его показывает `sudo mansur backup key`, и его стоит заранее
   сохранить в менеджер паролей. Без ключа копии не расшифровать никому, в том числе нам.
2. **Доступ к хранилищу.** Напишите в поддержку через бота, мы выдадим адрес и ключи
   доступа только к вашим копиям.

Дальше на новом сервере поставьте restic (`apt install restic` или агента Mansur:
он кладёт restic в `/usr/local/lib/mansur/restic`) и выполните:
```sh
export RESTIC_REPOSITORY=… AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… AWS_DEFAULT_REGION=ru-1
export RESTIC_PASSWORD='ключ шифрования'
restic snapshots
restic restore latest --target /root/restore
```
После этого восстанавливайте базы так же, как в шаге 3.

После того как всё проверено, удалите `/root/restore`: там лежат копии ваших данных.
