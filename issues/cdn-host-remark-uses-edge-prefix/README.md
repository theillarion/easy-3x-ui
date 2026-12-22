# В Host remark для CDN подставляется префикс edge-домена (`edge-yandex`) вместо метки узла (`ru1` / `ru2`)

**ID** I-009

**Статус** Решено

## Симптомы

- При добавлении CDN-инбаундов на два и более транзитных узла (например, `ru1.example.org` с edge-доменом `edge-yandex.ru1.example.org` и `ru2.example.org` с `edge-yandex.ru2.example.org`) в подписках клиента оба маршрута выводятся с одинаковым суффиксом `[edge-yandex]`:
  - `🇪🇺 AUTO 📱 MOBILE (Yandex) [edge-yandex]`
  - `🇪🇺 AUTO 📱 MOBILE (Yandex) [edge-yandex]`
- Аналогично для Selectel (`edge-selectel.ru2.example.org`) в `[]` подставляется `[edge-selectel]`. Из-за этого невозможно отличить транзитные узлы друг от друга, а провайдер уже указан в названии инбаунда.

## Причина

- В [inbounds.py](../../setup3ui/panel/inbounds.py) (`build_cdn_inbound`) и [reconfigure.py](../../setup3ui/deploy/reconfigure.py) (`_sync_cdn`) для `externalProxy[0].remark` вызывался `host_remark(backend["edge"])`, который берёт первую DNS-метку до точки (`edge-yandex`), а не метку домена самого узла (`ru1` / `ru2`).
- В `setup3ui/deploy/reconfigure.py` в цикле `kept_cdns` отсутствовало принудительное выравнивание `externalProxy[0].remark` (при неизменном `edge` / `path`), а вызов `prepare_host(...)` не передавал `remark=expected_host_remark`, оставляя значение `host_remark(backend["edge"])`.
- В [managed_inbounds.py](../../setup3ui/panel/managed_inbounds.py) (`panel_host_changes`) на центральной панели не согласовывались `Host`-записи для принятых (`adopted`) CDN-инбаундов (`network == "xhttp"`, `security == "none"`).

## Проверка в проекте

- `setup3ui/panel/inbounds.py` (`cdn_host_remark`, `build_cdn_inbound`)
- `setup3ui/deploy/reconfigure.py` (`_sync_cdn`, цикл `kept_cdns`)
- `setup3ui/panel/managed_inbounds.py` (`panel_host_changes`)
- `tests/test_inbound_templates.py`, `tests/test_panel_auto_hosts.py`, `tests/integration/test_cdn_runtime.py`

## Варианты решения

- Добавлена функция `cdn_host_remark(backend, config)` в `setup3ui/panel/inbounds.py`: берёт `host_remark(...)` от первого заданного поля узла (`domain`, `reality_address`, `direct_xhttp_address`), а если их нет — откатывается к `host_remark(backend["edge"])`.
- В `_sync_cdn` и в ветке `kept_cdns` файла `setup3ui/deploy/reconfigure.py` обновляется `externalProxy[0]["remark"]` и синхронизируется локальный `Host` на узле через `prepare_host(..., remark=expected_host_remark)`.
- В `panel_host_changes` (`setup3ui/panel/managed_inbounds.py`) добавлено согласование `Host`-записей принятых CDN-инбаундов на центральной панели по их `externalProxy[0]["remark"]`.

## Проверки

- Unit-тесты `tests/test_inbound_templates.py`, `tests/test_panel_auto_hosts.py`, `tests/test_reconfigure.py`, `tests/test_cdn_cli.py`, `tests/test_managed_inbounds.py`.
- Интеграционный тест `tests/integration/test_cdn_runtime.py` (проверяет `hosts[0]["remark"] == "ru1"`).
- Живая проверка на двух транзитных узлах и центральной панели (`node sync` + проверка JSON-подписки с отображением `[ru1]` и `[ru2]`).

## Открытые вопросы

Нет.
