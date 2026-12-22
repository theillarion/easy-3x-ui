# Проверить, фильтрует ли ТСПУ REALITY-отпечаток `chrome` и нужен ли переход на `firefox`

**ID** I-013

**Статус** Закрыто

Переход на `firefox` реализован и проверен в песочнице. Фильтрация ТСПУ в сети оператора не подтверждена.

## Симптомы

- В русскоязычных инструкциях и обсуждениях с лета 2026 советуют не использовать у REALITY отпечаток `chrome`: ТСПУ его якобы давно фильтрует, поэтому надо выбрать `firefox`. Речь не про установку браузера, а про поле `fingerprint` в настройках REALITY у клиента.
- В комментарии от 13.10.2026 в [Xray-core #7131](https://github.com/XTLS/Xray-core/issues/7131) на мобильном Yota: `chrome` (в Xray 26.10.x это профиль Chrome 133) — TLS handshake timeout 8426 мс, `firefox` 148 — 680 мс, `chrome` 155 — 733 мс. Автор пишет, что на его серверах `chrome` перестал работать везде, а `firefox` работает.
- Там же ссылаются на воспроизведение с настоящим Google Chrome из [Habr 1044396](https://habr.com/ru/articles/1044396/): ТСПУ замораживает соединение примерно на 120 с, если совпали подсеть/AS, «подозрительный» отпечаток (Chrome, Safari, iOS) и было больше 3 параллельных TLS-хендшейков к одному SNI за 60 с. С тремя соединениями проходит.
- В easy-3x-ui собственных жалоб и воспроизведений пока нет.

## Причина

- `fingerprint` в Xray — это профиль uTLS для TLS ClientHello, а не отпечаток браузера и не JS-fingerprint. «Поставить firefox» значит указать `firefox` в этом поле, а не установить браузер.
- В Xray 26.10.x значение `chrome` соответствовало профилю Chrome 133. По [Xray-core #7131](https://github.com/XTLS/Xray-core/issues/7131) ТСПУ режет такие соединения; это затрагивает и настоящий Chrome (Habr 1044396).
- В [Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) `chrome` переключили на Chrome 155+, в release notes написано «Chrome 155+ fingerprint by default, untargeted by TSPU yet» (09.11.2026). Совет «chrome плохой, нужен firefox» относится к прежнему профилю Chrome 133 и может быть устаревшим. Точные пороги из Habr — реконструкция по одному источнику, не официальная спецификация ТСПУ.
- С Xray 26.9.8 REALITY-сервер принимает только ClientHello с X25519MLKEM768. В [Xray-core #7259](https://github.com/XTLS/Xray-core/issues/7259) проходят `chrome`, `firefox`, `safari`, `randomized`, а `edge`, `ios`, `qq`, `random` получают `REALITY: received real certificate (potential MITM or redirection)`. [Документация Xray](https://xtls.github.io/en/config/transports/reality.html#realityobject) требует, чтобы fingerprint поддерживал ML-KEM, и гарантирует это только для `chrome`, `firefox`, `safari`.
- Актуальный [3x-ui 3.12.0](https://github.com/MHSanaei/3x-ui/releases/tag/v3.12.0) (29.11.2026) содержит Xray 26.11.9; предыдущая 3.11.0 несёт Xray 26.10.21 со старым профилем Chrome 133. Проект использует `ghcr.io/mhsanaei/3x-ui:latest`, поэтому на новой установке сейчас будет 3.12.0, а на давно не обновлённой — старый профиль.

## Поведение до изменения

- [Шаблон TCP REALITY](../../setup3ui/assets/templates/reality.json#L27) и [шаблон direct XHTTP](../../setup3ui/assets/templates/direct-xhttp.json#L24) — в `realitySettings.settings` задано `"fingerprint": "chrome"`. В 3x-ui 3.12.0 `applyShareRealityParams()` берёт его в `fp=` ссылки подписки.
- [Конвертер VLESS](../../setup3ui/panel/vless.py#L27) (REALITY) и [строка 34](../../setup3ui/panel/vless.py#L34) (TLS) — если в VLESS-ссылке нет `fp`, конвертер подставляет `"chrome"`.
- [Синхронизация exit](../../setup3ui/panel/exit_sync.py#L274) — fingerprint из `realitySettings.settings` exit-инбаунда (или `"chrome"`, если поле пустое) попадает в `realitySettings.fingerprint` outbound'ов `transit-*` и `warp-*` ([строка 239](../../setup3ui/panel/exit_sync.py#L239)).
- [compose.yml](../../setup3ui/assets/compose.yml#L5) — образ `ghcr.io/mhsanaei/3x-ui:latest` без фиксации версии Xray: какой профиль Chrome получится, зависит от версии образа.
- Шаблоны CDN (`yandex.json`, `selectel.json`, `timeweb.json`, `vk.json`) поле `fingerprint` не задают — в ссылке его не будет, а `vless_outbound()` без `fp` подставит `chrome`.
- [Тест exit sync](../../tests/test_exit_sync.py#L40) использует `fingerprint: "chrome"` только как пример формата.

## Рассмотренные варианты

- **Рекомендуется сначала проверить обновление, а не менять шаблоны:** на 3x-ui 3.12.0 (Xray 26.11.9+) `chrome` — уже Chrome 155, который в release notes Xray называют «untargeted by TSPU yet». Возможно, достаточно обновить образ и клиенты.
- Если на замере Chrome 155 всё же блокируется — переключить `chrome` на `firefox` в обоих шаблонах, в дефолтах `vless.py` и `exit_sync.py` и у существующих инбаундов (иначе в подписке останется `fp=chrome`). Нужны клиенты с Xray, который умеет `firefox` и ML-KEM; старые клиенты не подключатся к серверу 26.9.8+.
- Сделать отпечаток настраиваемым параметром, чтобы менять его без правки шаблонов. Это изменение поведения, нужно отдельное решение.
- Не переходить на `edge`, `ios`, `qq`, `random`: с сервером Xray 26.9.8+ они не работают из-за отсутствия ML-KEM.

## Реализация и проверки

- Штатные шаблоны TCP и прямого XHTTP REALITY передают `fp=firefox`. При перенастройке установщик обновляет старый `chrome` и пустое значение на управляемых инбаундах без пользовательского шаблона. [Подробности применения](../../docs/configuration.md).
- Конвертер ссылок REALITY и синхронизация exit используют `firefox` при отсутствии отпечатка и сохраняют явный выбор. TLS через CDN не менялся.
- В [интеграционном тесте](../../tests/integration/test_transports.py) проверены ссылки 3x-ui, экспорт и передача трафика по обоим транспортам REALITY и четырём маршрутам CDN. Миграция и выбор отпечатка для `transit-*` и `warp-*` проверены в unit-тестах.

## Оставшиеся проверки в сети оператора

- На одном сервере (Xray 26.11.9+), одном клиенте и у одного оператора сравнить только `fp=chrome` и `fp=firefox`: одиночное соединение и 4 параллельных TLS-хендшейка к одному SNI; замерить время TLS-handshake, доступность и таймауты.
- Повторить сравнение на Xray 26.10.x (Chrome 133) и после обновления до 3x-ui 3.12.0 / Xray 26.11.9 (Chrome 155), чтобы понять, лечится ли симптом обновлением.
- Проверить подключение старыми клиентами после смены на `firefox` (поддержка ML-KEM).

## Открытые вопросы

- Есть ли воспроизведение на сети пользователей easy-3x-ui: оператор, регион, версия клиента, версия 3x-ui/Xray, текст ошибки?
- Действительно ли Chrome 155 (Xray 26.11.9) не фильтруется на момент проверки в декабре 2026 года?
- Какие клиенты пользователей поддерживают `firefox` вместе с ML-KEM и какая минимальная версия Xray для этого нужна?
