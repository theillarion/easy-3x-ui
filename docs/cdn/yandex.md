# Yandex Cloud CDN

Подготовь домен origin `node.msk.example.com` и публичный домен `edge-yandex.msk.example.com`. [Общие требования](README.md#что-подготовить)

## В консоли Yandex Cloud

1. Создай ресурс Cloud CDN с источником `node.msk.example.com` и протоколом HTTPS до источника. Укажи `edge-yandex.msk.example.com` как основное имя ресурса. Для заголовка `Host` выбери собственное значение `node.msk.example.com`. В настройках SNI источника также укажи `node.msk.example.com`. [Создание ресурса](https://yandex.cloud/ru/docs/cdn/operations/resources/create-resource) · [Настройка SNI](https://yandex.cloud/ru/docs/cdn/operations/resources/configure-server-name)
2. Создай CNAME на значение из карточки CDN-ресурса. Для публичного HTTPS выбери сертификат `edge-yandex.msk.example.com` из Certificate Manager в том же каталоге Yandex Cloud. [Создание ресурса и TLS](https://yandex.cloud/ru/docs/cdn/operations/resources/create-resource)
3. После привязки сертификата выставь параметры проверенного ресурса из таблицы.

| Где смотреть | Что выставить |
| --- | --- |
| **Основные настройки** | Включи редирект с HTTP на HTTPS. |
| **HTTP-методы** | Разреши **`GET`, `HEAD`, `OPTIONS`**. Встроенный профиль `yandex` отправляет данные в заголовках `GET`. Сохрани заголовки XHTTP при пересылке. |
| **Кеширование** | Выключи кеш CDN и браузера. В параметрах ключа кеша оставь query и cookies в режиме игнорирования. Сохрани путь и параметры в запросах к origin. [Настройка кеширования](https://yandex.cloud/ru/docs/cdn/operations/resources/configure-caching) |
| **Сжатие** | Выключи GZIP и Brotli. |
| **Логи** | Оставь выгрузку логов выключенной, как на проверенном ресурсе. |

## В easy-3x-ui

На действующем узле с Caddy выполни:

```sh
sudo setup-3x-ui cdn add --provider yandex --edge edge-yandex.msk.example.com --origin node.msk.example.com --path generate
```

При новой установке выбери `yandex` в мастере или добавь в YAML:

```yaml
https: caddy
cdn:
  - provider: yandex
    edge: edge-yandex.msk.example.com
    origin: node.msk.example.com
    path: generate
```

[Проверка маршрута и подписки](README.md#как-проверить-после-настройки)
