# Будущие фичи

Здесь храним идеи для проекта. У каждой идеи своя папка с описанием в `README.md`.

```text
features/
├── README.md
├── auto-panel-credentials/
│   └── README.md
├── cdn-management/
│   └── README.md
├── exit-ipv4-priority/
│   └── README.md
├── exit-warp-route/
│   └── README.md
├── local-admin-token-auth/
│   └── README.md
├── panel-auto-subscription-hosts/
│   └── README.md
├── prebuilt-caddy-image/
│   └── README.md
├── random-xhttp-path/
│   └── README.md
├── reality-sni-pool/
│   └── README.md
├── subscription-route-guide/
│   └── README.md
├── transit-cli-add-exit/
│   └── README.md
├── transit-pinned-exits/
│   └── README.md
└── transit-reality-target/
    └── README.md
└── unified-cli-interface/
    └── README.md
```

## Список идей

- `F-001` · [Готовый образ Caddy](prebuilt-caddy-image/README.md) · В работе
- `F-002` · [Собственный SNI и локальный TLS target для REALITY на транзите](transit-reality-target/README.md) · Готово
- `F-003` · [Приоритет IPv4 для исходящего трафика на exit-ноде](exit-ipv4-priority/README.md) · Готово
- `F-004` · [Маршрут через Cloudflare WARP на exit-ноде](exit-warp-route/README.md) · Готово
- `F-005` · [Выделенные транзитные маршруты к каждой exit-ноде и дефолты FAILBACK](transit-pinned-exits/README.md) · Готово
- `F-006` · [Автогенерация логина и пароля панели при пустом вводе](auto-panel-credentials/README.md) · Готово
- `F-007` · [Подключение exit-ноды на transit одной CLI-командой по URL панели](transit-cli-add-exit/README.md) · Готово
- `F-008` · [Автоматическая настройка subscription_hosts на центральной панели через API node-sync](panel-auto-subscription-hosts/README.md) · Готово
- `F-009` · [Авторизация локальных команд через эфемерный admin-токен 3x-ui](local-admin-token-auth/README.md) · Готово
- `F-010` · [Единый CLI-интерфейс и аутентификация для `exit`, `node` и `client`](unified-cli-interface/README.md) · Готово
- `F-011` · [Управление CDN на действующем сервере, CLI-команды `cdn` и поддержка Timeweb](cdn-management/README.md) · Готово
- `F-012` · [Шапка CLI с версией и контактами](cli-header/README.md) · Идея
- `F-013` · [Памятка по выбору маршрута в описании подписки](subscription-route-guide/README.md) · В работе
- `F-014` · [Автозаполнение пула SNI при выборе цели REALITY, как в 3x-ui](reality-sni-pool/README.md) · Идея
- `F-015` · [Рандомизация пути XHTTP по умолчанию](random-xhttp-path/README.md) · Идея

## Как добавить идею

1. Присвой фиче следующий свободный порядковый идентификатор в формате `F-NNN` (`F-001`, `F-002`, `F-003`, ...). Идентификаторы уникальны и не переиспользуются даже при отмене или переносе фичи в архив.
2. Создай папку с коротким именем на английском в нижнем регистре без числового префикса. Разделяй слова дефисами, как в `features/prebuilt-caddy-image/`.
3. Скопируй шаблон ниже в `README.md` новой папки. Укажи `**ID** F-NNN` и начни со статуса «Идея».
4. Добавь строку с `F-NNN` и ссылкой на карточку в список выше. При смене статуса обнови карточку и список.

Используй «Идея» для предложения, «В работе» после начала реализации и «Готово», когда проверки пройдены.

## Шаблон

```markdown
# Название фичи

**ID** F-NNN

**Статус** Идея

## Проблема

Что сейчас работает медленно, неудобно или отсутствует?

## Предложение

Что изменится для пользователя? Опиши основной сценарий.

## Проверки

- Укажи, что нужно проверить перед переводом в статус «Готово».

## Открытые вопросы

- Запиши, какие решения ещё нужно принять. Если вопросов больше нет, напиши «Нет».
```
