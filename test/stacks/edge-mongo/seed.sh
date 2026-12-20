sleep 25
docker exec edge-mongo-mongo-auth-1 mongosh -u root -p mpw --quiet --eval 'db.getSiblingDB("app").users.insertMany([{a:1},{a:2}])'
docker exec edge-mongo-mongo-noauth-1 mongosh --quiet --eval 'db.getSiblingDB("app").users.insertMany([{a:1},{a:2}])'
docker exec edge-mongo-mongo-old-1 mongo --quiet --eval 'db.getSiblingDB("app").users.insertMany([{a:1},{a:2}])'
docker exec edge-mongo-bitnami-mongo-1 mongosh -u admin -p bmpw --quiet --eval 'db.getSiblingDB("app").users.insertMany([{a:1},{a:2}])'
