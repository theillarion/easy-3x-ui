# VK Cloud CDN

Профиль `vk` указан в [Unreleased](../../CHANGELOG.md#unreleased). Подготовь домен origin `node.msk.example.com` и публичный домен `edge-vk.msk.example.com`. [Общие требования](README.md#что-подготовить)

## В кабинете VK Cloud

1. Создай CDN-ресурс с одним источником `node.msk.example.com` по HTTPS. Включи доступ конечным пользователям, задай персональный домен `edge-vk.msk.example.com` и выбери пользовательское значение `Host` для запроса к источнику — `node.msk.example.com`. [Создание ресурса в документации VK Cloud](https://github.com/vk-cs/docs-public/blob/master/docs/ru/networks/cdn/instructions/create-resource/create-resource.md)
2. Направь CNAME персонального домена на техническое имя, выданное VK Cloud. Выбери Let's Encrypt или подключи свой сертификат и дождись готовности HTTPS. [Подготовка CDN-ресурса к работе](https://github.com/vk-cs/docs-public/blob/master/docs/ru/networks/cdn/instructions/create-resource/create-resource.md)
3. Открой настройки ресурса и выставь параметры профиля XHTTP.

| Где смотреть | Что выставить |
| --- | --- |
| **Кеширование** | Отключи кеш CDN и оставь кеширование в браузере выключенным. В профиле `xhttp` утилиты `cdn-manage` время жизни кеша равно `0`. |
| **Сжатие** | Выключи GZIP. |
| **Запрос к источнику** | Сохрани путь и параметры запроса, включая `session` и `part`. Проверь, что `GET` доходит до Caddy с исходным телом. |

Параметры сверены с профилем `xhttp` в `cdn-manage`. Передачу через Caddy и Xray проверяли в песочнице проекта. Для реального ресурса VK Cloud выполни проверку ниже.

## В easy-3x-ui

На действующем узле с Caddy выполни:

```sh
sudo setup-3x-ui cdn add --provider vk --edge edge-vk.msk.example.com --origin node.msk.example.com --path generate
```

При новой установке выбери `vk` в мастере или добавь в YAML:

```yaml
https: caddy
cdn:
  - provider: vk
    edge: edge-vk.msk.example.com
    origin: node.msk.example.com
    path: generate
```

[Требования к клиенту и проверка отправки данных](README.md#как-проверить-после-настройки)
