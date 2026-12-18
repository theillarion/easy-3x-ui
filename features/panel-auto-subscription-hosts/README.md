# Автоматическая настройка subscription_hosts на центральной панели через API node-sync

**ID** F-008

**Статус** Готово

## Проблема

Сейчас при добавлении новой `transit`- или `exit`-ноды командой `setup-3x-ui node add`, а также после добавления новой `exit`-ноды на существующий `transit` (`F-007`), на центральной панели (`role: panel`) приходится вручную прописывать и обновлять порты в `subscription_hosts` (`xhttp_inbound_port`, `warp_inbound_port`, `pinned_tcp_inbound_ports`, `pinned_xhttp_inbound_ports`) в `/opt/3x-ui/config.yml` и повторно запускать `install --config`.

## Предложение

Научить `role: panel` автоматически определять публичные endpoint-ы (`Hosts`) узлов через их `Node API token` (`scope: node-sync`, `GET <node_url>/panel/api/inbounds/list`), который уже используется при регистрации и синхронизации узлов из `panel_nodes`:

- по метаданным инбаундов узла (`streamSettings.network`, `externalProxy`, `tag`: `in-*-tcp`, `in-*-xhttp`, `in-*-tcp-warp`, `in-*-tcp-<slug>`, `in-*-xhttp-<slug>`) панель сама определяет публичный адрес, внешний порт (`443` для TCP, WARP и pinned-TCP; `8443` для XHTTP и pinned-XHTTP) и Host `remark` (`<transit>→<slug>` по `ADR-0006`);
- автонастройка `Hosts` выполняется в `setup-3x-ui node add`, `node replace`, `install --config`, а также через новую лёгкую команду **`setup-3x-ui node sync [--name <node>]`** (без `--name` проходит все узлы из `panel_nodes` — и `transit`, и `exit`, с `--name` — указанный узел, синхронизируя инбаунды и `Hosts` без полного `install --config` и не затрагивая привязки клиентов к инбаундам);
- автонастройка `Hosts` применяется только к штатным инбаундам `easy-3x-ui`; инбаунды, созданные вручную в веб-интерфейсе 3x-ui, не затрагиваются;
- ручной блок `subscription_hosts` в `/opt/3x-ui/config.yml` остаётся поддерживаемым как опциональное переопределение для нестандартных портов или доменов.

### Технические детали

- 3x-ui на `master` переименовывает теги синхронизированных инбаундов в формат `n<id>-in-<port>-tcp` и оставляет пустой `externalProxy` у XHTTP, поэтому роль `panel` получает оригинальные теги напрямую через `node-sync` API узла (`GET <node_url>/panel/api/inbounds/list`) и сопоставляет их с локальной БД `master` по `(nodeId, port)`.
- Команда `setup-3x-ui node add` сохраняет добавленный узел в `panel_nodes` внутри `/opt/3x-ui/config.yml`, чтобы `node sync` знал его `url` и `token_file`.

## Проверки

- Unit-тесты разбора ответа `node-sync` (`panel/api/inbounds/list`) для `exit` и `transit` (с `AUTO WARP` и несколькими `pinned_exits`), включая приоритет явных переопределений из `subscription_hosts`.
- Интеграционный тест в песочнице: добавление `exit` к `transit` (`F-007`) и обновление `panel` без ручного перечисления портов в `subscription_hosts`, проверка итоговых `Hosts` и подписки.

## Открытые вопросы

Нет.
