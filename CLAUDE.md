# mansur-agent — инструкции для Claude

- Общее состояние проекта: `docs/STATUS.md` в приватном репозитории Mansur-Cloud/mansur-server.
- `protocol/protocol.go` — источник истины для протокола; после правки в mansur-server выполнить `make sync-protocol`.
- Работаем в `main`, без force-push. Тексты для пользователей — на русском.
- Интеграционный тест бэкапа: `sudo test/integration/run.sh` (нужен Docker).
