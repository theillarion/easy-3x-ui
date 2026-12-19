# Единый CLI-интерфейс и аутентификация для `exit`, `node` и `client`

**ID** F-010

**Статус** Готово

## Проблема

- У подкоманд `exit`, `node` и `client` разные правила обязательных флагов и аутентификации: `node add` и `node replace` требуют `--name`, `--url`, `--token-file` и `--inbound`, не поддерживают `--auth-file` (логин/пароль/2FA) и не запрашивают недостающие поля в терминале, а `client add` требует `--name` и `--inbound`.
- В `exit remove` помимо флага `--name` существовал позиционный аргумент `<name>`, тогда как у остальных подкоманд использовался только флаг `--name`, а у `node` отсутствовала команда `list`.

## Предложение

Привести `setup-3x-ui exit`, `setup-3x-ui node` и `setup-3x-ui client` к единому предсказуемому поведению:

1. **Только флаг `--name` (и везде необязательный):**
   - Убрать позиционный аргумент из `exit remove`.
   - Без `--name`: `remove` и `replace` в терминале выводят нумерованный список для выбора; `node add` подставляет имя из домена URL и предлагает подтвердить/изменить; `node sync` синхронизирует все узлы из `panel_nodes`; в `--non-interactive` `remove` и `replace` без `--name` сразу возвращают ошибку.
2. **Никаких `required=True` для пользовательских параметров в интерактивном режиме:**
   - `--url`, `--name`, `--token-file`, `--auth-file`, `--inbound` (дефолт `all`) не являются обязательными в argparse.
   - Всё, что не передано флагами, в терминале запрашивается интерактивно; при `--non-interactive` (или без TTY) нехватка обязательных параметров сразу возвращает ошибку.
3. **Одинаковая аутентификация к удалённой панели (`exit add`, `node add`, `node replace`):**
   - Поддержка `--token-file` (готовый `Node API token`), `--auth-file` (YAML с `admin_username`, `admin_password`, опционально `two_factor_code`; при включённой 2FA без кода в терминале запрашивается код 2FA) и интерактивного ввода токена или логина/пароля/2FA в терминале.
   - Для `node add` и `node replace` при входе по логину/паролю/2FA токен с `scope: node-sync` автоматически создаётся на удалённом узле через `POST /panel/api/setting/apiTokens/create`, а сам токен (как при вводе в терминале, так и при автосоздании) сохраняется в `<install_dir>/tokens/<name>.token` с правами `0600`.
4. **Команда `setup-3x-ui node list [--json]`:** по аналогии с `exit list [--json]` показывает зарегистрированные узлы из `panel_nodes`.

## Проверки

- Unit-тесты `mint_remote_node_token_with_login`, `resolve_remote_node_token`, `node add` / `replace` / `remove` / `list`, `exit add` / `remove` и `client add` в интерактивном и неинтерактивном режимах.
- Интеграционный тест в песочнице: `node add --url <url> --auth-file <yaml> --non-interactive` без `--name`, `--token-file` и `--inbound` на живом 3x-ui 3.12.0 (создание токена `node-sync`, сохранение `tokens/<name>.token` с правами `0600`, синхронизация инбаундов, настройка `Hosts`, `node list --json`).

## Открытые вопросы

Нет.
