# Маршрут через Cloudflare WARP на exit-ноде (client → RU → EN → WARP)

**ID** F-004

**Статус** Готово

## Проблема

Даже при чистом IPv4 на `exit`-ноде (см. [F-003](../exit-ipv4-priority/README.md)) отдельные сервисы, правила WAF или региональные ограничения могут блокировать или ограничивать запросы с IPv4-адресов конкретного дата-центра/ASN.

При этом переводить весь трафик пользователей через бесплатный Cloudflare WARP по умолчанию нежелательно: через WARP периодически возникают капчи в Google Поиске, ограничения стриминга и просадки скорости. Пользователю нужен отдельный опциональный профиль в подписке, который выводит трафик через WARP, причём по транзитной цепочке (так как прямой доступ из РФ до `exit`-ноды часто заблокирован):

```text
client → RU (transit) → EN (exit) → Cloudflare WARP → интернет
```

## Предложение

Добавить на каждую `exit`-ноду (включено по умолчанию в [профиле exit](../../setup3ui/assets/roles/exit.yml), с возможностью отключения или переопределения в YAML; принятые архитектурные решения зафиксированы в [ADR-0002](../../docs/adr/0002-exit-warp-transit-route.md)) автоматическую настройку WARP-выхода и сквозного маршрута через `transit`:

1. **Получение и управление WARP на `exit` (файл или авторегистрация):**
   - Если в YAML указан локальный файл (`warp_outbound_file`, права `0600`) — установщик использует его напрямую без обращений к API регистрации Cloudflare (подходит для бесплатного WARP, WARP+ и Cloudflare Zero Trust; для каждой `exit`-ноды используется отдельный профиль).
   - Если `warp_outbound_file` не указан — установщик пробует автоматическую регистрацию на узле через подтверждённый API `3x-ui 3.12.0` (`POST /panel/api/xray/warp/data` для чтения сохранённого аккаунта, `POST /panel/api/xray/warp/reg` с `{privateKey, publicKey}` для регистрации, `POST /panel/api/xray/warp/config` для получения `interface.addresses`, `peers[0].public_key`, `peers[0].endpoint.host` и `client_id`), а при повторном запуске, резервном копировании и восстановлении сохраняет и переиспользует уже выданные реквизиты (идемпотентно, по аналогии с ключами REALITY и сертификатами ACME). При ошибке регистрации со стороны Cloudflare (`429`/`403` или недоступность) установщик завершает шаг с понятной подсказкой передать готовый файл `warp_outbound_file` (например, сгенерированный локально через `wgcf`) или явно отключить WARP (`warp: false`).
   - Из полученных реквизитов формируется userspace-outbound `wireguard` с тегом `warp` (проверен на `Xray 26.11.9` через `xray run -test`): `streamSettings.sockopt.domainStrategy: "ForceIPv4v6"`, `targetStrategy: "ForceIPv4v6"`, `noKernelTun: true`, `mtu: 1280`, 3-байтовый `reserved` (декодируется из `client_id` через `base64.b64decode`), `secretKey`, `address`, `peers` с настраиваемым `endpoint` (по умолчанию `engage.cloudflareclient.com:2408`). В качестве запасного направления на будущее `3x-ui 3.12.0` также поддерживает WARP MASQUE (`POST /panel/api/xray/warp/regMasque`, `protocol: "masque"` по UDP/443 QUIC), если хостер блокирует WireGuard UDP `2408`.
   - Маскировать секреты WARP (`secretKey`, `reserved`) в выводе `setup-3x-ui render` и в логах (по аналогии с выходом `transit` в [roles.py](../../setup3ui/panel/roles.py) и [role_apply.py](../../setup3ui/deploy/role_apply.py)).
   - Сохранить `direct` первым outbound на `exit` (инвариант [roles.py](../../setup3ui/panel/roles.py) и [role_apply.py](../../setup3ui/deploy/role_apply.py)), добавляя `warp` следом с контролем drift в `role-state.json`. Во время `install` на `exit` валидация выполняется через `xray run -test` и проверку работающего Xray (без активного сетевого теста в публичный интернет); фактическая доступность выхода проверяется через `observatory` на `transit` и `setup-3x-ui test`.

2. **Точка входа WARP-трафика на `exit` (`EN`) и экспорт для `transit`:**
   - На уже существующем инбаунде `exit` (`EN:443`) создаётся второй служебный VLESS-клиент (`ru1-warp`) без открытия новых публичных портов на `EN` (имя без общего префикса с `ru1-transit`, так как балансировщик Xray сопоставляет теги по префиксу).
   - Автоматически экспортируется отдельный JSON-файл outbound для `transit` (`outbounds/ru1-warp.json` с правами `0600`) рядом с `ru1-transit.json`.
   - Трафик этого клиента направляется правилом `user: ["ru1-warp"]` в `outboundTag: "warp"` **после** системных правил (`api`, `geoip:private`, `bittorrent`) и RU-блокировок `exit`, чтобы через WARP нельзя было обойти защиту от SSRF, блокировку торрентов и политику узла.

3. **Выделенный клиентский WARP-инбаунд и балансировка на `transit` (`RU`):**
   - На `transit` добавляется отдельный клиентский инбаунд `🇪🇺 AUTO WARP сервер` на стандартном порту `:443` через [Caddy L4](../../setup3ui/deploy/caddy.py) с отдельным поддоменом/SNI (`warp.<domain>`, локальный TLS target по модели [F-002](../transit-reality-target/README.md)), чтобы пользователь мог переключиться на WARP отдельным 5-м профилем в подписке (`AUTO`, `AUTO FAILBACK`, `AUTO WARP`, `DIRECT`, `DIRECT FAILBACK`). Инбаунд `AUTO WARP` на `transit` включается, когда в YAML заданы `transit.warp_outbound_files` (или явный флаг `warp_inbound: true`), сохраняя обратную совместимость для `transit`-конфигов без DNS-записи `warp.<domain>`. При реализации в [reconfigure.py](../../setup3ui/deploy/reconfigure.py) сначала реализуется добавление `AUTO WARP` и маршрута Caddy L4 на действующем `transit` на месте (со снимком и откатом); если обновление на месте окажется невозможным, допускается переразворот через `uninstall --purge-data` + `install --config` и `node replace` на центральной панели — **строго с предварительным бэкапом** на случай отката.
   - Экспортированные WARP-выходы от одной или нескольких `exit`-нод загружаются на `transit` в отдельный `leastPing`-балансировщик `proxy-warp` (`fallbackTag: "blocked"`, мониторинг через `observatory`).
   - В [transit/routing.json](../../setup3ui/assets/presets/transit/routing.json) и сборке роли сохраняется поведение `AUTO` для RU-ресурсов: `category-ru`, `geoip:ru` и `ru-available-only-inside` уходят напрямую с `RU` (`direct`), а `ru-blocked` и зарубежный трафик WARP-инбаунда идут в `proxy-warp` (не перехватываясь общим правилом в `proxy`).
   - Сохраняется fail-closed защита, как для основного `transit`: при отсутствии настроенных/готовых WARP-выходов трафик клиентов WARP-инбаунда блокируется (`blocked`), а не утекает через `direct` транзита.

4. **Интеграция с центральной панелью (`panel`) и `F-003`:**
   - WARP-инбаунд узла `RU` синхронизируется в центральную `panel` через `panel_nodes` и автоматически попадает в пользовательские подписки.
   - Согласовать поддержку управляемых `outbounds` роли `exit` в [roles.py](../../setup3ui/panel/roles.py), [role_state.py](../../setup3ui/panel/role_state.py) и [role_apply.py](../../setup3ui/deploy/role_apply.py) с [F-003](../exit-ipv4-priority/README.md).
   - Системный firewall (`nftables`/`ufw`) и сетевые интерфейсы хоста не изменяются (используется userspace WireGuard внутри Xray).

## Проверки

- **Unit-тесты:** валидация YAML-параметров WARP для `exit` и `transit`, оба сценария получения реквизитов (`warp_outbound_file` используется без сетевых запросов к регистрации Cloudflare; ошибка авторегистрации выводит понятную подсказку про `warp_outbound_file` / `wgcf` и `warp: false`), сборка `warp`-outbound и балансировщика `proxy-warp`, порядок правил (`geoip:private`/`bittorrent`/RU-блокировки до `warp`; `ru-blocked` не перехватывает WARP-инбаунд в `proxy`), маскирование `secretKey` и `reserved` в `render`, контроль drift в `role-state.json`, fail-closed блокировка на `transit` без WARP-выходов.
- **Функциональные проверки CLI:** `validate`, `render`, идемпотентный повторный запуск с сохранением ключей WARP, `--force-role-conflicts`, отсутствие секретов WARP в stdout/stderr и `logs/setup.log`.
- **Интеграционные тесты в Docker-песочнице Debian 13 (автономно, без обращения к реальному Cloudflare):**
  - мок эндпоинта регистрации WARP и локальный контейнер WireGuard peer в изолированной Docker-сети (по аналогии с Pebble для ACME);
  - сквозная цепочка `Xray-клиент → transit (WARP-инбаунд) → exit → локальный WireGuard peer → тестовый HTTPS-сервер`, подтверждающая выход через WireGuard peer, при сохранении обычного `AUTO` через `exit` `direct`;
  - проверка блокировки `geoip:private` и RU-доменов на маршруте WARP;
  - повторный запуск сохраняет ключи и клиентов, ошибка регистрации/применения корректно откатывается, восстановление из SQLite с 2FA сохраняет конфигурацию WARP.
- **Выкладка и контрольная проверка на реальных узлах:**
  - Управление DNS-записью `warp.<domain>` выполняется штатной локальной CLI-утилитой `dns` (deSEC DNS; доступность и авторизация проверены).
  - Развёртывание на узлах (`exit`, `transit`, `panel`), перенос экспортированного файла выхода и проверка всех профилей подписки выполняются автономно через `~/.ssh/config` и штатные команды `setup-3x-ui` (с обязательным бэкапом до изменений и проверкой всех профилей подписки: `cdn-cgi/trace` с `warp=on` на `AUTO WARP`, доступность YouTube/Google/AI и неизменность работы обычного `AUTO`).

## Открытые вопросы

Нет.
