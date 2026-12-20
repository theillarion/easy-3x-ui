# Selectel CDN

Подготовь домен origin `node.msk.example.com` и публичный домен `edge-selectel.msk.example.com`. [Общие требования](README.md#что-подготовить)

## В кабинете Selectel

1. Создай CDN-ресурс со своим источником `node.msk.example.com`. На вкладке источника оставь HTTPS, задай `node.msk.example.com` как Hostname для запроса к источнику и укажи это же значение как SNI. [Создание ресурса](https://docs.selectel.ru/cdn/resources/create-resource/) · [HTTPS и SNI источника](https://docs.selectel.ru/cdn/source/configure-http-source-connection/)
2. Добавь персональный домен `edge-selectel.msk.example.com`, направь его CNAME на имя, которое выдал Selectel, и подключи TLS-сертификат для персонального домена. [Домены ресурса](https://docs.selectel.ru/cdn/resources/domains/)
3. Примени настройки из таблицы и дождись статуса `ACTIVE`.

| Где смотреть | Что выставить |
| --- | --- |
| **Источник** | HTTPS, порт `443`, Host и SNI — `node.msk.example.com`. Таймауты подключения, ожидания ответа и отправки запроса — **30 / 7500 / 7500 секунд**, как на проверенном ресурсе. |
| **Ограничения** | Добавь к стандартным методам **`POST` и `DELETE`**. Встроенный профиль `selectel` отправляет данные через `DELETE` с телом. [HTTP-методы](https://docs.selectel.ru/cdn/content/http-methods/) |
| **Кэширование** | Отключи кеш CDN. Выключи учёт query и cookies в ключе кеша. Сохрани исходные параметры в запросе к origin. [Настройки кеша](https://docs.selectel.ru/cdn/content/manage-cache-settings/) |
| **Оптимизация** | Выключи GZIP и Brotli. |
| **Логи** | Оставь выгрузку логов выключенной, как на проверенном ресурсе. |

Таймауты **30 / 7500 / 7500** взяты из журнала живой проверки. Если кабинет ограничивает значения, их можно задать через API или `cdn-manage`. [API Selectel CDN](https://docs.selectel.ru/api/cdn/)

## В easy-3x-ui

На действующем узле с Caddy выполни:

```sh
sudo setup-3x-ui cdn add --provider selectel --edge edge-selectel.msk.example.com --origin node.msk.example.com --path generate
```

При новой установке выбери `selectel` в мастере или добавь в YAML:

```yaml
https: caddy
cdn:
  - provider: selectel
    edge: edge-selectel.msk.example.com
    origin: node.msk.example.com
    path: generate
```

[Проверка маршрута и подписки](README.md#как-проверить-после-настройки)
