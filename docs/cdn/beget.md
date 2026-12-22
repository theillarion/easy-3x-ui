# Beget CDN

Профиль `beget` использует XHTTP в режиме `packet-up`. Настройки транспорта взяты из [профиля Beget в web-panel-proxy](https://github.com/POLESNIESOVETI12/web-panel-proxy/blob/7092d21701b8fcc0867cac6b0719e381b02e24ec/wpp_cdn.py#L232-L274).

## Настройка CDN

1. Подготовь [домены и сертификаты](README.md#что-подготовить). Для подключения к источнику укажи HTTPS на порту 443. В примере имя источника, SNI и заголовок `Host` совпадают с `node.msk.example.com`.
2. Подключи публичное имя `edge-beget.msk.example.com` к ресурсу Beget и включи для него HTTPS.
3. Отключи кеширование и сжатие для пути XHTTP. Проверь, что CDN передаёт на источник `GET` с телом и сохраняет путь и параметры запроса. Профиль передаёт идентификатор сессии в `sid`, номер части в `offset`, а заполнение в `_token`.

## Настройка узла

В мастере выбери `beget` или добавь запись в список `cdn` при `https: caddy`.

```yaml
cdn:
  - provider: beget
    edge: edge-beget.msk.example.com
    origin: node.msk.example.com
    path: /media/hls/7f42a9c1/segment0.ts
```

В примере путь заканчивается на `segment0.ts`, как в исходном профиле. Можно указать свой уникальный путь или выбрать `generate` для стандартного пути установщика с окончанием `index.m3u8`.

На действующем узле с Caddy тот же маршрут можно добавить командой.

```sh
sudo setup-3x-ui cdn add --provider beget --edge edge-beget.msk.example.com --origin node.msk.example.com --path /media/hls/7f42a9c1/segment0.ts --non-interactive
```

Обнови подписку и [проверь передачу данных в обе стороны](README.md#как-проверить-после-настройки). Если скачивание работает, а отправка зависает, проверь, доходит ли тело `GET` до источника.
