# Проблемы (Issues)

Здесь фиксируются найденные проблемы, инциденты и расследования проекта. У каждой проблемы своя папка с описанием в `README.md`.

```text
issues/
├── README.md
├── caddy-header-limit-431-yandex-upload/
│   └── README.md
├── cdn-host-remark-uses-edge-prefix/
│   └── README.md
├── config-flag-disables-interactive/
│   └── README.md
├── exit-remove-deleted-inbound-scope/
│   └── README.md
├── installer-defaults/
│   └── README.md
├── node-name-case-inconsistency/
│   └── README.md
├── node-sync-adopted-inbound-tags/
│   └── README.md
├── outbounds-permission-denied/
│   └── README.md
├── reality-chrome-fingerprint-tspu/
│   └── README.md
├── reality-shared-sni-timeouts/
│   └── README.md
├── role-drift-redacted-before-aliases/
│   └── README.md
├── subscription-config-order/
│   └── README.md
├── transit-ipv6-timeouts/
│   ├── README.md
│   └── downloads.csv
├── xhttp-cdn-download-stall/
│   └── README.md
└── xhttp-seq-placement-old-client/
    └── README.md
```

## Список проблем

- `I-001` · [Ошибка `SeqPlacement must be path when SessionPlacement is path` в старом Xray-core на XHTTP](xhttp-seq-placement-old-client/README.md) · Решено
- `I-002` · [Нет доступа к файлам и подкаталогам `/opt/3x-ui` (`outbounds`, конфиги, бэкапы) под обычным пользователем (`permission denied`)](outbounds-permission-denied/README.md) · Открыто
- `I-003` · [Передача `--config` принудительно отключает интерактивный ввод учётных данных](config-flag-disables-interactive/README.md) · Решено
- `I-004` · [Ошибка `exit remove`: удалённый pinned-инбаунд остаётся в `transit.tags`](exit-remove-deleted-inbound-scope/README.md) · Решено
- `I-005` · [Ошибка `node sync`: `nodes.py` не принимает переименованные 3x-ui инбаунды `n<nodeId>-in-<port>-tcp`](node-sync-adopted-inbound-tags/README.md) · Решено
- `I-006` · [Несогласованный регистр имён узлов в `node add` и проверках `panel_nodes`](node-name-case-inconsistency/README.md) · Открыто
- `I-007` · [Конфликт ролевых правил скрыт за `[redacted]` и срабатывает до переименования `aliases`](role-drift-redacted-before-aliases/README.md) · Открыто
- `I-008` · [Caddy возвращает `HTTP 431` на XHTTP-выгрузке через Yandex CDN (заголовок `X-Cache-Data` > 17 КБ)](caddy-header-limit-431-yandex-upload/README.md) · Решено
- `I-009` · [В Host remark для CDN подставляется префикс edge-домена (`edge-yandex`) вместо метки узла (`ru1` / `ru2`)](cdn-host-remark-uses-edge-prefix/README.md) · Решено
- `I-010` · [Нужен заданный порядок конфигов подписки в клиентском приложении](subscription-config-order/README.md) · Решено
- `I-011` · [При установке выключать Dry Mode по умолчанию и предлагать email для ACME по домену](installer-defaults/README.md) · Решено
- `I-012` · [Прерывистое зависание загрузок XHTTP через Yandex Cloud CDN и Selectel](xhttp-cdn-download-stall/README.md) · Открыто
- `I-013` · [Проверить, фильтрует ли ТСПУ REALITY-отпечаток `chrome` и нужен ли переход на `firefox`](reality-chrome-fingerprint-tspu/README.md) · Закрыто
- `I-014` · [Тайм-ауты REALITY по IPv6 между transit и exit. Проверка Happy Eyeballs](transit-ipv6-timeouts/README.md) · Открыто
- `I-015` · [Общий SNI REALITY на всех выходах: отказ DIRECT и ручная синхронизация при смене цели](reality-shared-sni-timeouts/README.md) · Открыто

## Как добавить проблему

1. Присвой проблеме следующий свободный порядковый идентификатор в формате `I-NNN` (`I-001`, `I-002`, `I-003`, ...). Идентификаторы уникальны и не переиспользуются даже при закрытии или переносе.
2. Создай папку с коротким именем на английском в нижнем регистре без числового префикса. Разделяй слова дефисами, как в `issues/xhttp-seq-placement-old-client/`.
3. Скопируй шаблон ниже в `README.md` новой папки. Укажи `**ID** I-NNN` и начни со статуса «Открыто».
4. Добавь строку с `I-NNN` и ссылкой на карточку в список выше. При смене статуса обнови карточку и список.

Используй статусы: «Открыто», «В работе», «Решено», «Закрыто».

## Шаблон

```markdown
# Название проблемы

**ID** I-NNN

**Статус** Открыто

## Симптомы

Что именно ломается, на какой версии клиента/сервера и какое сообщение об ошибке видно?

## Причина

Подтверждённая причина или текущая гипотеза.

## Проверка в проекте

Как проблема проявляется в конфигах, шаблонах или коде `easy-3x-ui`?

## Варианты решения

Какие есть способы исправления и какой рекомендуется?

## Проверки

- Что нужно проверить после исправления перед переводом в статус «Решено».

## Открытые вопросы

- Какие решения или проверки ещё требуются. Если вопросов нет, напиши «Нет».
```
