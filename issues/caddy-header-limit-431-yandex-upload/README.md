# Caddy возвращает `HTTP 431` на XHTTP-выгрузке через Yandex CDN (заголовок `X-Cache-Data` > 17 КБ)

**ID** I-008

**Статус** Решено

## Симптомы

- При работе клиента VLESS XHTTP через Yandex Cloud CDN скачивание (download) проходит на полной скорости, а выгрузка (upload — например, этап выгрузки в Speedtest) обрывается или показывает почти нулевой трафик.
- При прямой проверке на origin (`node.ru1.example.org` и `edge-yandex.ru1.example.org`) GET-запрос с заголовком `X-Cache-Data`:
  - до добавления `max_header_size 64KB` в Caddy: до `17000` байт проходил (`HTTP 400`), а от `22000`+ байт отбивался Caddy с `HTTP 431 Request Header Fields Too Large`;
  - после добавления `max_header_size 64KB` в Caddy: до `43500` байт по HTTP/2 через Yandex CDN проходит до Xray (`HTTP 400`), а начиная с `43692` байт (что соответствует `scMaxEachPostBytes: "32768"` в base64url) сам edge Yandex CDN обрывает HTTP/2 поток (`curl rc=16`).

## Причина

- Шаблон `setup3ui/assets/templates/yandex.json` использовал `uplinkDataPlacement: "header"`, `uplinkDataKey: "X-Cache-Data"`, `scMaxEachPostBytes: "32768"`, `serverMaxHeaderBytes: 65536`.
- В `setup3ui/deploy/caddy.py` (`render_caddy`) в глобальном блоке `servers :443` отсутствовала директива `max_header_size 64KB`. Стандартный лимит Go/Caddy (~16–20 КБ общих заголовков) отбрасывал крупные пакеты выгрузки до передачи их в Xray.
- Кроме того, при `scMaxEachPostBytes: "32768"` base64url-кодирование в заголовке `X-Cache-Data` даёт `ceil(32768 / 3) * 4 = 43692` байта, что превышает лимит размера HTTP/2-заголовков на стороне Yandex Cloud CDN (~43.5 КБ на заголовок). При этом `uplinkChunkSize` помечен в 3x-ui как outbound-only (не попадает в ссылку) и в одном запросе всё равно укладывается в один заголовок, поэтому фактический размер заголовка определяется именно `scMaxEachPostBytes`.

## Проверка в проекте

- `setup3ui/deploy/caddy.py` (`render_caddy`, блок `servers :443`)
- `tests/test_caddy.py`
- `tests/integration/test_cdn_runtime.py`

## Варианты решения

- Добавить `\t\tmax_header_size 64KB` внутрь `servers :443` в `render_caddy` (`setup3ui/deploy/caddy.py`), чтобы соответствовать `serverMaxHeaderBytes: 65536` в `yandex.json`.
- Снизить `scMaxEachPostBytes` в `setup3ui/assets/templates/yandex.json` с `"32768"` до `"24576"` (24 КБ сырых данных → `32768` байт в base64url, с запасом >10 КБ ниже лимита HTTP/2 заголовков Yandex Cloud CDN).
- После добавления `max_header_size 64KB` и первого снижения `scMaxEachPostBytes` до `"24576"` единичные потоки начали проходить, но при многопоточной выгрузке (8–24 потока в Ookla Speedtest) через Yandex Cloud CDN при старых `scMinPostsIntervalMs: "10"` и `xmux.maxConcurrency: "16-32"` продолжались массовые сбросы (`0/12 OK`, `502 Bad Gateway` и `500 Internal Server Error`), а в CI интеграционный тест `test_cdn_runtime.py` получил `431` при отправке `24 КБ` заголовка в маршрут `timeweb` (без `serverMaxHeaderBytes: 65536`).
- Итоги полного 48-прогонного сравнения конфигураций и выбор **варианта C** зафиксированы в [ADR-0008](../../docs/adr/0008-yandex-cdn-xhttp-upload-tuning.md):
  - `scMaxEachPostBytes: "20480"` (`27308` байт в base64url + служебные заголовки `< 32 КБ`);
  - `scMinPostsIntervalMs: "40-60"`;
  - `scMaxBufferedPosts: 64`;
  - `xmux.maxConcurrency: "4-8"`, `xmux.hMaxRequestTimes: "200-400"`.

## Проверки

- Unit-тесты `tests/test_caddy.py` и `tests/test_inbound_templates.py`: проверка `max_header_size 64KB` в `servers :443` и всех параметров варианта C в `yandex.json`.
- Интеграционный тест `tests/integration/test_cdn_runtime.py`: проверка HTTPS-запроса на decoy-корень `/` с заголовком `X-Cache-Data` размером `27308` байт (`HTTP 200`, Caddy не возвращает `431`).
- Живая проверка `caddy validate`, `caddy reload`, `node sync` и 8-поточной + 1-поточной выгрузки через Yandex CDN на обоих транзитных узлах.

## Открытые вопросы

Нет.
