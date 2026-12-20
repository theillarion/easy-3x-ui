# Нет доступа к файлам и подкаталогам `/opt/3x-ui` (`outbounds`, конфиги, бэкапы) под обычным пользователем (`permission denied`)

**ID** I-002

**Статус** Открыто

## Симптомы

Под обычным пользователем (`docker_user`) с правом `sudo` сам каталог `/opt/3x-ui` открывается и показывает содержимое в `ls`, но попытка зайти почти в любой подкаталог (`outbounds`, `backups`, `tokens`, `db`) или прочитать созданные/перезаписанные файлы (`config.yml`, `caddy-config/Caddyfile`, `outbounds/*.json` через `cat` / `scp`) падает с `permission denied`.

## Причина

Проблема носит системный характер для всего дерева `/opt/3x-ui` (а не только для `outbounds/`):

1. В [managed.py](../../setup3ui/deploy/managed.py#L54-L60) функция `grant_installation_access` при первичной установке однократно выполняет `setfacl -R -P -m u:<uid>:rX <dir>` — поэтому корень `/opt/3x-ui` сохраняет ACL и доступен для входа.
2. Default ACL (`-d`) не выставляется, а любая последующая запись через `atomic_write(..., 0o600)` ([files.py](../../setup3ui/host/files.py)) создаёт новый временный файл `root:root` с правами `0o600` без ACL (причём `chmod 0600` сбрасывает ACL-маску в `mask::---` даже при наличии default ACL).
3. `grant_installation_access` не вызывается повторно после мутирующих команд (`reconfigure`, `backup`, `cdn`, `exit`, `node`), поэтому все файлы и каталоги, созданные или перезаписанные после установки (`config.yml`, `Caddyfile`, `backups/`, `tokens/`, `outbounds/`), теряют доступ для `docker_user`.
4. Дополнительно в [clients.py](../../setup3ui/panel/clients.py#L189-L190) `outbounds/` создаётся с `0o700`, а на строке [134](../../setup3ui/panel/clients.py#L134) строго проверяются права `0o600` на файле outbound.

## Проверка в проекте

- [managed.py](../../setup3ui/deploy/managed.py#L54-L60): `grant_installation_access` (`setfacl -R -P -m u:<uid>:rX`) вызывается только при установке, без default ACL и без повторения после изменений.
- [files.py](../../setup3ui/host/files.py#L22-L27): `check_root_owned_directory` допускает групповое чтение (например `0o750`), если владелец `root` и нет битов записи `0o022`; `atomic_write` выставляет `0o600` новому файлу.
- [clients.py](../../setup3ui/panel/clients.py#L134): проверка `path.stat().st_mode & 0o777 != 0o600` и `mkdir(mode=0o700)` на строках [189-190](../../setup3ui/panel/clients.py#L189-L190).
- Тесты [test_panel_clients.py](../../tests/test_panel_clients.py#L89) и [test_roles_runtime.py](../../tests/integration/test_roles_runtime.py#L748) явно проверяют `0o600` на файле outbound.

## Варианты решения

- **Вариант 1 (сохранять ACL системно во всём `/opt/3x-ui`):** после каждой мутирующей операции (`reconfigure`, `backup`, `cdn`, `exit`, `node`, обновление конфига) переприменять `grant_installation_access` (или восстанавливать ACL в `atomic_write`), при необходимости разграничив секретные подкаталоги.
- **Вариант 2 (групповое чтение `root:<docker_user>` + `0750`/`0640`):** перевести дерево `/opt/3x-ui` (или несекретные конфиги + при согласовании `outbounds/`) на группу `docker_user` с правами `0750`/`0640`, сохраняя `root` владельцем и `mode & 0o022 == 0` под требования `check_root_owned_directory`.
- **Вариант 3 (строгий `0700`/`0600` для секретов + явный `sudo` UX):** оставить закрытые права на секретные подкаталоги (`outbounds/`, `tokens/`, `backups/`, `db/`), добавив CLI-команду/подсказки для чтения/переноса без ручного `sudo cat`.

## Проверки

- После выбора решения проверить доступ `docker_user` к `/opt/3x-ui` после повторного запуска `reconfigure`, `cdn add`, `exit add`, `node add` и `backup`, обновить unit/интеграционные тесты (`test_panel_clients.py`, `test_roles_runtime.py`, `test_managed_inbounds.py`) и документацию (`docs/configuration.md`).

## Открытые вопросы

- Нужно ли выдавать `docker_user` read-only доступ на всё дерево `/opt/3x-ui` (включая `outbounds/`, `tokens/`, `db/`, `backups/`) или разделить на читаемые конфиги (`config.yml`, `caddy-config/`) и секретные каталоги, оставив последние строго `0700`/`0600`?
