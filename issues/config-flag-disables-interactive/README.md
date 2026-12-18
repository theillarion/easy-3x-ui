# Передача `--config` принудительно отключает интерактивный ввод учётных данных

**ID** I-003

**Статус** Решено

## Симптомы

При повторном применении конфигурации (`sudo setup-3x-ui install --config /opt/3x-ui/config.yml`), а также в командах `client add --config`, `node add/replace/remove --config` и `reset --config` в живом терминале (TTY), если в YAML отсутствуют `admin_username` или `admin_password`, команда завершается ошибкой `ValueError: Provide admin_username and admin_password for panel API changes.` вместо запроса логина и пароля с клавиатуры.

## Причина

1. В `setup3ui/cli.py` режим `interactive` вычислялся как `not args.config`, смешивая «конфиг передан через файл» с «неинтерактивный режим».
2. В `setup3ui/deploy/reconfigure.py::_login()` проверка `if interactive and sys.stdin.isatty() and not auth:` требовала пустой словарь `auth`, из-за чего при передаче любого конфига без кредов запрос с клавиатуры не срабатывал.

## Проверка в проекте

- `setup3ui/cli.py`: `interactive=not args.config` в `_client_command`, `_node_command`, `reset`, `apply_config` и `install`.
- `setup3ui/deploy/reconfigure.py`: `_login()` не запрашивал недостающие `admin_username` / `admin_password` по отдельности и игнорировал `interactive=False` для 2FA.

## Варианты решения

Отделить передачу `--config` от неинтерактивного режима:

- Добавить явный флаг `--non-interactive` в CLI (`main`, `client add`, `node add/replace/remove`).
- Вычислять возможность диалога через `sys.stdin.isatty() and not args.non_interactive`.
- В `_login()` запрашивать отсутствующие `admin_username` и `admin_password` по отдельности, если `interactive and sys.stdin.isatty()`.

## Проверки

- Unit-тесты `tests/test_cli_dispatch.py`, `tests/test_reconfigure.py`, `tests/test_lifecycle.py`, `tests/test_connections.py`.

## Открытые вопросы

Нет.
