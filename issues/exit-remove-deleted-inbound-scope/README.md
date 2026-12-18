# Ошибка `exit remove`: удалённый pinned-инбаунд остаётся в `transit.tags`

**ID** I-004

**Статус** Решено

## Симптомы

- При выполнении `sudo setup-3x-ui exit remove --name en3` (на версии `v0.7.0`) после удаления инбаундов `en3` применение конфигурации падает с ошибкой:
  `Error: Transit client inbound 'in-8454-tcp-en3' is missing, disabled or remote.`
- После сбоя срабатывает штатный откат из бэкапа и `en3` остаётся подключённой.

## Причина

- В `setup3ui/deploy/reconfigure.py` перед удалением инбаундов вызывается `prepare_transit(...)`, который через `verify_transit_inbounds(...)` (`setup3ui/panel/inbounds.py`) собирает `transit.tags` из всех текущих локальных инбаундов 3x-ui (`list(dict.fromkeys([*tags, *sorted(local)]))`). На этом шаге удаляемые инбаунды (`in-8454-tcp-en3`, `in-8455-xhttp-en3`) ещё существуют в 3x-ui и попадают в `transit.tags`.
- Далее `reconfigure.py` удаляет эти инбаунды через `panel/api/inbounds/del/{id}` и сразу вызывает `apply_transit(...)`, где `_verify_client_scope` (`setup3ui/deploy/transit.py`) проверяет наличие всех тегов из `transit.tags` в 3x-ui. Поскольку `in-8454-tcp-en3` только что удалён, проверка падает.

## Проверка в проекте

- `setup3ui/deploy/reconfigure.py` (сбор `deleted_inbound_ids`, вызов `prepare_transit`, удаление инбаундов и вызов `apply_transit`).
- `setup3ui/deploy/transit.py` (`prepare_transit`, `_verify_client_scope`).
- `setup3ui/panel/inbounds.py` (`verify_transit_inbounds`).
- В существующих тестах `tests/test_exit_sync.py` функция `apply_config` была замокана, поэтому связка `prepare_transit` → удаление инбаундов → `apply_transit` не проверялась.

## Варианты решения

- Передавать набор тегов удаляемых инбаундов (`exclude_tags` / `deleted_inbound_tags`) в `prepare_transit` и `verify_transit_inbounds`, чтобы удаляемые pinned- и warp-инбаунды не попадали в `transit.tags` и `with_transit_block`.

## Проверки

- Unit-тест в `tests/test_reconfigure.py` / `tests/test_exit_sync.py` на реальный проход `apply_config(..., allow_remove_pinned=True)` без мока `prepare_transit`/`apply_transit` (удаление одной из нескольких `exit`-нод и удаление последней `exit`-ноды с переходом в `allow_pending_exits`).
- Интеграционный тест `exit add` → `exit remove` в песочнице.

## Открытые вопросы

Нет.
