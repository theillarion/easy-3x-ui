# Несогласованный регистр имён узлов в `node add` и проверках `panel_nodes`

**ID** I-006

**Статус** Открыто

## Симптомы

- При интерактивном `setup-3x-ui node add` для URL вида `https://master.en4.example.org/<path>/` установщик предлагает в скобках имя в нижнем регистре (`Node name [en4]:`), не предупреждая, что регистр сохраняется буквально (в `config.yml`, 3x-ui и пути `/opt/3x-ui/tokens/<name>.token`), даже когда уже добавленные узлы названы в верхнем регистре (`RU1`, `EN1`, `EN2`, `EN3`).
- При обращении к существующему узлу в другом регистре (`node remove --name en4` / `node replace --name EN4`) поведение команд расходится: `node sync` находит узел через `casefold()`, а `node remove` и `node replace` падают с ошибкой `Direct node <name> has an ambiguous or invalid registration on the panel.`

## Причина

- `derive_node_name_from_url()` в `setup3ui/panel/exit_sync.py` возвращает первый DNS-лейбл хоста как есть (в нижнем регистре), не приводя его к единому регистру и не учитывая стиль уже настроенных `panel_nodes`.
- В кодовой базе смешаны регистрозависимое и регистронезависимое сравнения имён узлов:
  - `setup3ui/deploy/lifecycle.py` (`_sync_panel_nodes_config`, `add_panel_node`, `sync_panel_nodes`) сравнивает имена через `casefold()`.
  - `setup3ui/panel/nodes.py` (`_find_direct_node`) ищет совпадения через `casefold()`, но затем требует точного равенства `matches[0].get("name") != name`.
  - `setup3ui/panel/managed_inbounds.py` (`panel_nodes_by_name`) и `setup3ui/panel/exit_sync.py` (`save_node_token_file`) работают с точным регистром.

## Проверка в проекте

- `setup3ui/panel/exit_sync.py` (`derive_node_name_from_url`, `save_node_token_file`)
- `setup3ui/cli.py` (`_node_command`)
- `setup3ui/panel/nodes.py` (`validate_node_name`, `_find_direct_node`)
- `setup3ui/deploy/lifecycle.py` (`sync_panel_nodes`, `add_panel_node`)
- `setup3ui/panel/managed_inbounds.py` (`panel_nodes_by_name`)

## Варианты решения

- **Вариант A (рекомендуемый):** зафиксировать единое правило нормализации/регистра для имён узлов (например, `derive_node_name_from_url()` предлагает верхний регистр `EN4` либо подстраивается под регистр существующих `panel_nodes`, а поиск в `node remove` / `node replace` / `node sync` резолвит каноническое имя из `panel_nodes` и панели регистронезависимо, без ложного `ambiguous or invalid registration`).
- **Вариант B:** нормализовать все имена узлов на этапе валидации (`validate_node_name`). Такой вариант ломает обратную совместимость для уже существующих записей в 3x-ui и путей `tokens/<name>.token`, поэтому требует отдельной миграции.

## Проверки

- Unit-тесты на `derive_node_name_from_url`, регистронезависимый и канонический поиск в `node add`, `node sync`, `node replace`, `node remove`.
- Проверка сохранения обратной совместимости для уже зарегистрированных узлов и файлов токенов в `/opt/3x-ui/tokens/`.

## Открытые вопросы

- Какой регистр считать каноническим по умолчанию в подсказке `Node name [...]` — верхний (`EN4`, `RU2`) или нижний (`en4`, `ru2`).
