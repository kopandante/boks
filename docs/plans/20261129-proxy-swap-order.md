# Upgrade прокси: новый контейнер готовится до остановки старого (todo#481)

Цель: `boks proxy upgrade` создаёт новый прокси и подключает его к сетям приложений, пока старый
работает. Обрыв на 80 и 443 остаётся только на остановку старого, два rename и start. На hb-sites
22.11 подключение к сетям между create и start заняло 42 с.

- AC1: порядок — `rm -f boks-proxy.new`, create `boks-proxy.new`, network connect к сетям маршрутов,
  stop `boks-proxy`, rename в `.old`, rename `.new` → `boks-proxy`, start, ответ admin API, sysctl, rm `.old`.
- AC2: create или network connect не прошли — `.new` удалён, stop не вызывался, ошибка «the proxy was not touched».
- AC3: `.new`, оставленный оборванным прогоном, удаляется, upgrade идёт дальше.
- AC4: rename `.new` не прошёл после stop — старый возвращён и отвечает, `.new` удалён.
- AC5: Reshape (пересоздание под egress) идёт тем же путём: create до stop.

Проверка: `go test ./internal/proxy/ ./cmd/...` под mac-slot.

- [x] код и тесты
- [ ] PR, /review-loop, сертификация, merge
- [ ] клиент boks для hb-sites — с этой правкой (следующий upgrade hb-sites, по слову владельца)
