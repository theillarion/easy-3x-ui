# Авторизация локальных команд через эфемерный admin-токен 3x-ui

**ID** F-009

**Статус** Готово

## Проблема

- Сейчас локальные команды `sudo setup-3x-ui` (`exit add`, `exit remove`, `node add/sync/replace/remove`, `client`, `install --config`, `reality-sni`) требуют логин/пароль (и 2FA) локальной панели через `_login` в `setup3ui/deploy/reconfigure.py`, хотя CLI уже запускается от `root` и имеет доступ к контейнеру `3x-ui`.
- В `setup-3x-ui exit remove` имя ноды принимается только через `--name <name>`, из-за чего интуитивный вызов `setup-3x-ui exit remove en3` завершается ошибкой `unrecognized arguments`.

## Предложение

- Для обращений к локальному API `3x-ui` (`PanelAPI` в `setup3ui/panel/api.py`) использовать Bearer-токен со scope `admin`, получаемый в память на время работы команды через:
  `docker exec ... /app/x-ui setting -getApiToken -tokenName setup-3x-ui-cli -tokenScope admin`
- Не сохранять этот токен на диск и в `config.yml`: при каждом повторном вызове 3x-ui автоматически перевыпускает токен с этим именем и отзывает предыдущий (`401`).
- Токен не требует перезапуска 3x-ui, не требует CSRF-токена, пароля и 2FA, работает на всех локальных `panel/api/*` эндпоинтах (проверено на 3x-ui 3.12.0: `server/status`, `server/restartXrayService`, `server/xrayObservatory`, `inbounds/*`, `hosts/*`, `setting/all|update`, `xray/|update|warp/data`, `nodes/list`, `clients/*`) и сосуществует параллельно с `node-sync` токеном `setup-3x-ui`.
- Сохранить фолбэк на логин/пароль/2FA (или `--config`), если контейнер 3x-ui старой версии не поддерживает `-tokenScope admin` или если выдача токена не удалась.
- Дополнительно поддержать в `setup-3x-ui exit remove` необязательный позиционный аргумент (`setup-3x-ui exit remove en3`) наряду с `--name en3` и интерактивным выбором без аргументов.

## Проверки

- Unit-тесты `PanelAPI` в режиме Bearer-токена и `_login` с автоматическим получением `setup-3x-ui-cli` и фолбэком на логин/пароль.
- Unit-тесты CLI `exit remove <name>` (позиционный аргумент, `--name`, конфликт обоих, интерактивный список без аргументов).
- Интеграционный тест в песочнице: выполнение `exit add/remove`, `node sync` и `install --config` на панели с включённой 2FA без передачи логина/пароля и проверка, что `node-sync` токен `setup-3x-ui` остаётся рабочим.

## Открытые вопросы

Нет.
