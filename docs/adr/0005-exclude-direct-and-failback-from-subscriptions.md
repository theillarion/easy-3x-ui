# ADR-0005: Исключение DIRECT и FAILBACK из подписок через excludeFromSub

**Статус** Принято · **Дата** 2026-12-18 · **Связь** дополняет [ADR-0003](0003-transit-pinned-exits-and-failback-defaults.md)

Чтобы скрыть прямые и резервные профили из клиентских подписок без поломки транзитных маршрутов и диагностики:

- **`#FLAG DIRECT сервер` (`exit`, `in-8444-tcp`):** остаётся включённым (`enable: true`), так как через него работают служебные транзитные клиенты `ru1-transit` и `ru1-warp`, но получает `excludeFromSub: true` (`reality_exclude_from_sub: true` в `roles/exit.yml`). Экспорт outbound через `panel/api/clients/links/...` продолжает работать при `excludeFromSub: true`.
- **`#FLAG DIRECT FAILBACK сервер` (`exit`, `in-8443-xhttp`):** сохраняет `enable: false` и дополнительно получает `excludeFromSub: true` (`direct_xhttp_exclude_from_sub: true` в `roles/exit.yml`).
- **`#FLAG TRANSIT FAILBACK сервер` (`transit`, `in-8451+2i-xhttp-<slug>`):** сохраняет `enable: false` и дополнительно получает `excludeFromSub: true` (`pinned_exits_failback_exclude_from_sub: true` в `roles/transit.yml`, с возможностью переопределения на конкретный `exit` через `pinned_exits[].failback_exclude_from_sub`).
- **Активные профили (`AUTO`, `AUTO FAILBACK`, `AUTO WARP`, `#FLAG TRANSIT`):** сохраняют `enable: true` и `excludeFromSub: false`.

## Рассмотренные альтернативы

- **Выключить `enable: false` на `#FLAG DIRECT сервер`:** отклонено — отключает входящий TCP REALITY на `exit` и ломает транзитные цепочки `ru1-transit` и `ru1-warp` (`AUTO`, `AUTO FAILBACK`, `AUTO WARP`, `#FLAG TRANSIT`).
- **Оставить `excludeFromSub: false` на выключенных `FAILBACK`-инбаундах:** отклонено — при временном включении `FAILBACK` для диагностики или тестов он сразу попадает в пользовательские подписки.
- **Заводить отдельный служебный инбаунд только для `transit`:** отклонено — требует лишнего порта и усложняет конфигурацию, тогда как встроенный флаг `excludeFromSub` в 3x-ui решает задачу штатно.

## Последствия

- Для публикации `#FLAG DIRECT сервер` в подписки достаточно снять флаг `excludeFromSub` в 3x-ui или задать `reality_exclude_from_sub: false` в YAML.
- Для публикации `#FLAG DIRECT FAILBACK сервер` или `#FLAG TRANSIT FAILBACK сервер` в подписки требуется как включить `enable`, так и снять `excludeFromSub` (или задать соответствующие флаги в YAML).
- Для ранее установленных узлов `read_config(..., installed=True)` сохраняет `excludeFromSub: false` до явного повторного применения новой конфигурации.
