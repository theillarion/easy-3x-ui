# ADR-0004: Не задавать дефолтные sessionIDPlacement и seqPlacement в шаблонах CDN-XHTTP

**Статус** Принято · **Дата** 2026-12-18 · **Проблема** [I-001](../../issues/xhttp-seq-placement-old-client/README.md)

Из встроенных шаблонов CDN-XHTTP (`setup3ui/assets/templates/selectel.json`, `setup3ui/assets/templates/yandex.json`) удалены явные `"sessionIDPlacement": "path"` и `"seqPlacement": "path"`. В Xray-core `"path"` является значением по умолчанию как в старых версиях (`sessionPlacement`/`seqPlacement`, PR #5414), так и в новых (`sessionIDPlacement`/`seqPlacement`, PR #6258 / `26.6+` / `26.11.9`), поэтому сетевое поведение и итоговый конфиг в памяти не меняются, но убирается лишний шум в подписках и несовместимость со старыми клиентами (`26.1.31`: `unsupported seq placement: path`).

## Рассмотренные альтернативы

- **Оставить явные `"sessionIDPlacement": "path"` и `"seqPlacement": "path"`:** отклонено — избыточные дефолты, ломающие Xray `26.1.31` до фикса issue #5631.
- **Использовать старое имя `sessionPlacement` или подстраивать кастомные профили с не-`path` placement (`header`/`query`/`cookie`) под устаревший Happ `4.6.0`:** отклонено — новый Xray-core игнорирует старое имя `sessionPlacement`, а старый Xray-core в Happ `4.6.0` игнорирует `sessionIDPlacement` и падает с `SeqPlacement must be path when SessionPlacement is path`; для не-`path` placement нужно обновлять клиент до Xray `>= 26.6`.

## Последствия

- На проводе и в Xray-core поведение шаблонов `selectel.json` и `yandex.json` полностью сохраняется; все встроенные XHTTP-шаблоны (`direct-xhttp.json`, `selectel.json`, `yandex.json`) не задают дефолтные `*Placement`-ключи.
- Регрессионный тест в `tests/test_inbound_templates.py` запрещает возвращать дефолтные `sessionIDPlacement`, `sessionPlacement` и `seqPlacement` во встроенные XHTTP-шаблоны.
- Для кастомных CDN-профилей с `header`/`query`/`cookie` остаётся требование использовать клиент со свежим Xray-core (`>= 26.6`).
