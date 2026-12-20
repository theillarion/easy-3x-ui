# Timeweb Cloud CDN

Подготовь домен origin `node.msk.example.com` и публичный домен `edge-timeweb.msk.example.com`. [Общие требования](README.md#что-подготовить)

## В кабинете Timeweb Cloud

1. Открой «Сети» → «CDN» и добавь ресурс с источником типа «Домен». Укажи `node.msk.example.com` и оставь HTTPS для источника. Запрос к Caddy должен приходить с `Host: node.msk.example.com`. [Создание ресурса](https://timeweb.cloud/docs/cdn/create)
2. Добавь `edge-timeweb.msk.example.com` как собственный домен раздачи. Если DNS находится у другого провайдера, создай CNAME на технический домен ресурса из Timeweb Cloud. Подключи HTTPS для собственного домена. [Источник и домены раздачи](https://timeweb.cloud/docs/cdn/settings/origin-and-domains) · [Управление SSL](https://timeweb.cloud/docs/cdn/ssl)
3. Открой настройки ресурса и выставь параметры профиля XHTTP.

| Где смотреть | Что выставить |
| --- | --- |
| **Кэширование** | Выключи кеш на CDN и в браузере. В профиле `xhttp` утилиты `cdn-manage` время жизни кеша равно `0`. [Настройки кеширования](https://timeweb.cloud/docs/cdn/settings/cache) |
| **Контент и подключение** | Выключи GZIP. Оставь HTTP/2 включённым и включи перенаправление с HTTP на HTTPS. [Настройки производительности](https://timeweb.cloud/docs/cdn/settings/performance) · [Управление SSL](https://timeweb.cloud/docs/cdn/ssl) |
| **HTTP-заголовки и методы** | Проверь, что запрос `GET` передаётся вместе с телом, исходным путём и параметрами `session` и `part`. Это нужно для отправки данных в профиле `timeweb`. |

Параметры взяты из профиля `xhttp` в `cdn-manage`. В журнале агент дошёл до попытки создания ресурса, которую Timeweb отклонил.

## В easy-3x-ui

На действующем узле с Caddy выполни:

```sh
sudo setup-3x-ui cdn add --provider timeweb --edge edge-timeweb.msk.example.com --origin node.msk.example.com --path generate
```

При новой установке выбери `timeweb` в мастере или добавь в YAML:

```yaml
https: caddy
cdn:
  - provider: timeweb
    edge: edge-timeweb.msk.example.com
    origin: node.msk.example.com
    path: generate
```

[Требования к клиенту и проверка отправки данных](README.md#как-проверить-после-настройки)
