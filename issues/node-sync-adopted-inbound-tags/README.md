# Ошибка `node sync`: `nodes.py` не принимает переименованные 3x-ui инбаунды `n<nodeId>-in-<port>-tcp`

**ID** I-005

**Статус** Решено

## Симптомы

- При выполнении `sudo setup-3x-ui node sync` на центральной панели (`role: panel`) с подключёнными узлами (`RU1`, `EN1`, `EN2`), у которых 3x-ui 3.12.0 переименовал принятые инбаунды, команда ждёт 60 секунд, откатывает БД из бэкапа и завершается с ошибкой:
  `Error: Node RU1 did not confirm synchronization of its selected inbounds.`

## Причина

- Сам 3x-ui 3.12.0 при принятии совместимого инбаунда или конфликте тегов между несколькими узлами переименовывает синхронизированный инбаунд на центральной панели в формат `n<nodeId>-in-<port>-tcp` (отбрасывая суффиксы вроде `-en2`/`-en3` и заменяя `-xhttp` на `-tcp`, например `adopted compatible inbound "in-8452-tcp-en2" on node RU1 as "n3-in-8452-tcp"`, `in-8453-xhttp-en2` → `n3-in-8453-tcp`, `in-8443-xhttp` → `n4-in-8443-tcp`) и автоматически дописывает эти локальные теги в `nodes.inboundTags`.
- Проверка в `setup3ui/panel/nodes.py` ломается в двух местах:
  1. `NodeUpdate.matches()` требует строгого равенства `sorted(row["inboundTags"]) == self.desired["inboundTags"]`, хотя 3x-ui дописал туда алиасы `n<nodeId>-...`.
  2. `NodeUpdate.synced()` сопоставляет синхронизированные инбаунды только через `tag` и `tag.removeprefix(f"n{node_id}-")`, что даёт `in-8452-tcp` вместо `in-8452-tcp-en2` и `in-8453-tcp` вместо `in-8453-xhttp-en2`.

## Проверка в проекте

- `setup3ui/panel/nodes.py` (`NodeUpdate.matches`, `NodeUpdate.synced`, `prepare_nodes`).
- В интеграционном тесте `tests/integration/test_roles_runtime.py::test_panel_auto_hosts_and_node_sync_with_2fa` подключался только один `exit`-узел без `pinned_exits` и без конфликтов/переименований тегов, поэтому сценарий с `adopted compatible inbound` не воспроизводился.

## Варианты решения

- Сохранять в `NodeUpdate` соответствие выбранных удалённых инбаундов по `(tag, port)` (удалённые инбаунды уже загружаются в `prepare_nodes`).
- В `NodeUpdate.matches()` считать `inboundTags` совпавшим, если все `desired["inboundTags"]` присутствуют в `row["inboundTags"]`, а любые дополнительные элементы в `row["inboundTags"]` являются локальными алиасами `n<nodeId>-...` для этого узла (без лишних чужих тегов).
- В `NodeUpdate.synced()` сопоставлять привязанные инбаунды узла по тегу, `tag.removeprefix(f"n{node_id}-")` **или порту** из выбранного набора удалённых инбаундов, проверяя точное совпадение количества и портов.

## Проверки

- Unit-тесты `NodeUpdate.matches` и `NodeUpdate.synced` на переименованные теги (`n3-in-8452-tcp` для `in-8452-tcp-en2`, `n3-in-8453-tcp` для `in-8453-xhttp-en2`, `n4-in-8443-tcp` для `in-8443-xhttp`) и автодобавленные алиасы в `nodes.inboundTags`.
- Интеграционный тест в песочнице с двумя узлами с одинаковыми тегами/портами (`EN1` + `EN2`) и/или `transit` с добавлением нового `pinned`-инбаунда и последующим `setup-3x-ui node sync`.

## Открытые вопросы

Нет.
