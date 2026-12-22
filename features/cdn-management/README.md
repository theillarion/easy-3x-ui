# Управление CDN на действующем сервере, CLI-команды `cdn` и поддержка Timeweb

**ID** F-011

**Статус** Готово

## Проблема

- На действующем узле с `role: transit` (`reconfigure.py`) запрещено добавлять и менять `cdn:` (`Keep the existing client transports when reapplying a transit role.`), хотя при чистой установке CDN-инбаунды уже маршрутизируются в AUTO (`proxy`), а для `warp` и `pinned_exits` безопасное добавление через `adding_clients` уже реализовано.
- Нет CLI-команд для управления CDN на уже установленном узле в едином стиле с `exit`, `node` и `client` (`F-010`).
- Поддерживаются только `selectel` и `yandex`; нет встроенного провайдера и шаблона для Timeweb Cloud CDN (`timeweb`).

## Предложение

- Добавить группу команд `setup-3x-ui cdn {add,list,remove}`, работающую как интерактивно без флагов, так и полностью через флаги с `--non-interactive`:
  - `cdn add`: `--provider {selectel,yandex,timeweb}`, `--edge`, опционально `--origin` (по умолчанию `node.<domain>`), `--path` (по умолчанию `generate`), `--port`, `--remark`, `--install-dir`, `--config`, `--non-interactive`, `--force-role-conflicts`.
  - `cdn list [--json]`.
  - `cdn remove`: интерактивный выбор по номеру или `--edge` / `--port`, `--yes`, `--non-interactive`.
- Добавить третьего поддерживаемого провайдера `timeweb`:
  - шаблон XHTTP-инбаунда `setup3ui/assets/templates/timeweb.json`, валидацию в `config.py`, поддержку в `inbounds.py` и `caddy.py`;
  - профиль `timeweb`: `mode: "packet-up"`, `uplinkHTTPMethod: "GET"`, `uplinkDataPlacement: "body"`, `sessionIDPlacement: "query"` (`sessionIDKey: "session"`), `seqPlacement: "query"` (`seqKey: "part"`), файловый путь вида `/media/hls/<hex>/index.m3u8` (требует актуального Xray-core на клиенте по `I-001`), `scMaxEachPostBytes: "400000-800000"`, `scMaxBufferedPosts: 48`, `scMinPostsIntervalMs: "50-100"`, `xPaddingBytes: "550-1450"`, `xPaddingObfsMode: true`, `xPaddingPlacement: "header"`, `xPaddingHeader: "X-Request-ID"`, `xPaddingMethod: "tokenish"`, `xmux` (`maxConcurrency: "4-8"`, `maxConnections: 0`, `cMaxReuseTimes: 0`, `hMaxRequestTimes: "600-900"`, `hMaxReusableSecs: "1800-3000"`, `hKeepAlivePeriod: 0`, `enableXmux: true`).
- В `setup3ui/deploy/caddy.py` для всех CDN-маршрутов (`@xhttpN`) добавлять заголовки `Cache-Control "no-store, no-cache"`, `CDN-Cache-Control "no-store"` и `X-Accel-Buffering "no"` поверх `flush_interval -1`.
- Разрешить безопасное добавление и удаление `cdn` на работающем `role: transit` (через `cdn add` / `cdn remove` и декларативно через `install --config`) с использованием поэтапного `adding_clients` + `create_transit_clients`, автоматическим включением тегов CDN в `regular_tags` (`easy-3x-ui-transit-route` → AUTO `proxy`), обновлением `Caddyfile` и откатом из бэкапа при ошибке.
- Обеспечить работу нескольких CDN разных провайдеров на одном узле (один `origin: node.<domain>`, разные `path` и автоподбор локальных портов `8080`, `8081`, ...), а также корректный `node sync` на `role: panel` без перезаписи `externalProxy`.

## Проверки

- Unit-тесты валидации `cdn[]` (включая `timeweb`), проверки `timeweb.json` в `test_inbound_templates.py`, генерации инбаундов/тегов, наличия заголовков `Cache-Control`, `CDN-Cache-Control` и `X-Accel-Buffering` и рендера `Caddyfile` для нескольких CDN на одном `origin` в `test_caddy.py`, CLI `cdn add` / `list` / `remove` (интерактив и `--non-interactive`).
- Unit- и функциональные тесты `reconfigure.py` на безопасное добавление и удаление `cdn` на `role: transit` (попадание тегов в AUTO `proxy`, откат при сбое).
- Интеграционный тест в песочнице: `cdn add` на действующем `transit` → `node sync` на `panel` (проверка сохранности `externalProxy`) → `cdn remove`.
- Обновление `docs/configuration.md`, `config.example.yml` и `README.md`.

## Принятые решения

1. **Дефолтный `remark` (`A`):** на `role: transit` используется формат `🇪🇺 AUTO 📱 MOBILE (Selectel)` / `🇪🇺 AUTO 📱 MOBILE (Yandex)` / `🇪🇺 AUTO 📱 MOBILE (Timeweb)` (если не заданы явный `remark` или свой шаблон в `inbound_templates`); в штатных шаблонах `selectel.json`, `yandex.json`, `timeweb.json` и на остальных ролях используется `CDN (Selectel)`, `CDN (Yandex)`, `CDN (Timeweb)`.
2. **Обновление существующего CDN:** достаточно `setup-3x-ui cdn add` + `setup-3x-ui cdn remove` (пересоздание вместо правки на месте).
3. **Допустимые роли для `setup-3x-ui cdn`:** разрешено на всех ролях с `https: caddy`, кроме `role: panel` (`transit`, `exit`, `none`).

## Открытые вопросы

Нет.
