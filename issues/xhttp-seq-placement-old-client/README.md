# Ошибка `SeqPlacement must be path when SessionPlacement is path` в старом Xray-core на XHTTP

**ID** I-001

**Статус** Решено

## Симптомы

В клиенте Happ iOS `4.6.0` при подключении к VLESS/XHTTP-профилю (профиль для обхода белых списков LTE) возникает ошибка:

`Критическая ошибка XrayCore: SeqPlacement must be path when SessionPlacement is path`

## Причина

Несовместимость версий Xray-core между новым форматом XHTTP и устаревшим ядром Xray внутри клиента Happ `4.6.0`:

- В Xray-core после PR #5414 (январь 2026) поле называлось `sessionPlacement` (без `ID`), при пустом значении принимало дефолт `"path"`, а `seqPlacement` из `cookie`/`header`/`query` при `SessionPlacement == "path"` отвергалось ровно этой ошибкой.
- В Xray-core PR #6258 (июнь 2026, актуальные версии `26.6+` / `26.11.9`) поле переименовано в `sessionIDPlacement`, а проверка `SeqPlacement must be path when SessionPlacement is path` удалена.
- Когда сервер/подписка отдаёт новый синтаксис (`sessionIDPlacement` + `seqPlacement` в `header`/`query`/`cookie`) либо `sessionPlacement: "path"` (опущено) + `seqPlacement != "path"`, старый Xray-core в Happ `4.6.0` игнорирует неизвестное `sessionIDPlacement`, подставляет `SessionPlacement = "path"` и падает на `seqPlacement`.

## Проверка в проекте

- Штатные Direct XHTTP REALITY ([direct-xhttp.json](../../setup3ui/assets/templates/direct-xhttp.json)) не содержат `*Placement` — не затронуты.
- Штатные CDN-XHTTP шаблоны ([selectel.json](../../setup3ui/assets/templates/selectel.json) и [yandex.json](../../setup3ui/assets/templates/yandex.json)) явно задают `"sessionIDPlacement": "path"` и `"seqPlacement": "path"`. Они не вызывают именно ошибку `SeqPlacement must be path...` (т.к. `seqPlacement == "path"`), но явное указание дефолтного `"path"` избыточно и на совсем старых ядрах (`26.1.31`, до фикса Xray-core issue #5631) может вызывать другую ошибку — `unsupported seq placement: path`.
- Если в кастомном/боевом CDN-XHTTP заданы `sessionIDPlacement` и `seqPlacement` в `header`/`query`/`cookie`, старые клиенты вроде Happ `4.6.0` гарантированно ловят `SeqPlacement must be path when SessionPlacement is path`.

## Варианты решения

Принятое решение зафиксировано в [ADR-0004](../../docs/adr/0004-cdn-xhttp-omit-default-placements.md):

- В штатных CDN-шаблонах `easy-3x-ui` ([selectel.json](../../setup3ui/assets/templates/selectel.json), [yandex.json](../../setup3ui/assets/templates/yandex.json)) удалены избыточные дефолтные `"sessionIDPlacement": "path"` и `"seqPlacement": "path"`.
- На клиенте для кастомных CDN-профилей с не-`path` placement (`header`/`query`/`cookie`): обновить Happ до версии со свежим Xray-core (`>= 26.6`, с поддержкой `sessionIDPlacement`), либо убрать оба поля из кастомного профиля, если CDN работает с дефолтным `path`.

## Проверки

- Прогнаны unit-тесты (`test_inbound_templates`, включая регрессионный тест `test_builtin_xhttp_templates_omit_default_placement_keys`, `test_config`, `test_caddy`, `test_reconfigure`) и `setup_3x_ui.py validate --config config.example.yml`.

## Открытые вопросы

По шаблонам `easy-3x-ui` решение принято (`ADR-0004`). Проверка конкретного стороннего/боевого профиля `[LTE] ОБХОД БЕЛЫХ СПИСКОВ...` остаётся вне репозитория.
