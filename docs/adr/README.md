# Архитектурные решения (ADR)

Здесь фиксируются принятые технические и архитектурные решения проекта. Каждое решение хранится в отдельном файле `NNNN-<slug>.md` с последовательным номером `ADR-NNNN`.

```text
docs/adr/
├── README.md
├── 0001-exit-direct-ipv4-priority.md
├── 0002-exit-warp-transit-route.md
├── 0003-transit-pinned-exits-and-failback-defaults.md
├── 0004-cdn-xhttp-omit-default-placements.md
├── 0005-exclude-direct-and-failback-from-subscriptions.md
├── 0006-pinned-transit-host-remark-format.md
├── 0007-exit-service-client-node-scoped-defaults.md
└── 0008-yandex-cdn-xhttp-upload-tuning.md
```

## Список решений

- `ADR-0001` · [Приоритет IPv4 (`ForceIPv4v6`) и `routeOnly: false` на роли `exit`](0001-exit-direct-ipv4-priority.md) · Принято (`F-003`)
- `ADR-0002` · [Схема маршрута WARP (`AUTO WARP` на `transit` + второй служебный клиент на `exit`)](0002-exit-warp-transit-route.md) · Принято (`F-004`)
- `ADR-0003` · [Выделенные транзитные маршруты к каждой `exit`-ноде и дефолты `FAILBACK`](0003-transit-pinned-exits-and-failback-defaults.md) · Принято (`F-005`)
- `ADR-0004` · [Не задавать дефолтные `sessionIDPlacement` и `seqPlacement` в шаблонах CDN-XHTTP](0004-cdn-xhttp-omit-default-placements.md) · Принято (`I-001`)
- `ADR-0005` · [Исключение `DIRECT` и `FAILBACK` из подписок через `excludeFromSub`](0005-exclude-direct-and-failback-from-subscriptions.md) · Принято
- `ADR-0006` · [Автоматический формат Host remark `<transit>→<exit-slug>` для выделенных транзитных маршрутов](0006-pinned-transit-host-remark-format.md) · Принято
- `ADR-0007` · [Уникальные имена служебных клиентов на роли `exit` по имени узла](0007-exit-service-client-node-scoped-defaults.md) · Принято
- `ADR-0008` · [Тюнинг параметров XHTTP-выгрузки через Yandex Cloud CDN (вариант C)](0008-yandex-cdn-xhttp-upload-tuning.md) · Принято (`I-008`)

## Как добавить решение

1. Найди максимальный номер среди файлов в `docs/adr/` и увеличь его на 1 (`0001`, `0002`, `0003`, ...). Номера уникальны и не переиспользуются даже при замене или отмене решения.
2. Создай файл `NNNN-<slug>.md` с коротким именем на английском в нижнем регистре и словами через дефис.
3. Используй шаблон ниже и добавь строку со ссылкой в список выше.
4. Допустимые статусы: `Предложено`, `Принято`, `Устарело`, `Заменено ADR-NNNN`.

## Шаблон

```markdown
# ADR-NNNN: Название решения

**Статус** Принято · **Дата** YYYY-MM-DD · **Фича** F-NNN

Короткое описание (1–3 предложения): контекст, что именно решили и почему.

## Рассмотренные альтернативы

- **Альтернатива:** почему не выбрана.

## Последствия

- Что меняется для кода, эксплуатации или других решений.
```
