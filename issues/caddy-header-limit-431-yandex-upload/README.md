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

## Проверки

- Unit-тест `tests/test_caddy.py`: проверка наличия `max_header_size 64KB` в `servers :443`.
- Интеграционный тест `tests/integration/test_cdn_runtime.py`: проверка HTTPS-запроса на CDN XHTTP-маршрут с заголовком `X-Cache-Data` размером `24576` байт (Caddy не возвращает `431`).
- Живая проверка `caddy validate`, `caddy reload` и HTTP-запросов с `X-Cache-Data` > 22 КБ через origin и Yandex CDN.

## Открытые вопросы

Нет.
