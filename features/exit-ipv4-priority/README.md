# Приоритет IPv4 для исходящего трафика на exit-ноде

**ID** F-003

**Статус** Идея

## Проблема

На выходной ноде (`role: exit`) с dual-stack сетью (IPv4 + IPv6) исходящий клиентский трафик уходит в интернет по IPv6, из-за чего сервисы с жёсткой антибот-проверкой и неточным GeoIP для подсетей дата-центров отклоняют запросы.

Воспроизведено на YouTube (по HAR-трассировке): запрос `POST https://www.youtube.com/youtubei/v1/player` через ~6,4 с получает `HTTP 403` (`content-type: text/html; charset=UTF-8`) со страницей Google `Sorry... automated queries` вместо JSON, что полностью ломает воспроизведение даже под авторизованным аккаунтом. При этом IPv4 на том же сервере работает без `403`. Помимо YouTube, подсети IPv6 VPS часто блокируются или неверно определяются по региону в Google Search, Gemini/Antigravity, OpenAI (ChatGPT/API), Anthropic (Claude/API), Cloudflare WAF и стриминговых сервисах.

Причина в текущей конфигурации `setup-3x-ui`:

1. Контейнер `panel` в [Docker Compose](../../setup3ui/assets/compose.yml) запускается с `network_mode: host` и наследует сетевой стек хоста (IPv4 + IPv6 и системный резолвер).
2. В базовом шаблоне Xray [xray-default.json](../../setup3ui/assets/xray-default.json) у выхода `direct` (`protocol: freedom`) не задана стратегия разрешения доменов (по умолчанию `AsIs`). В результате `freedom` не использует встроенный DNS Xray при соединении и опирается на системный/Go-диалер, предпочитающий IPv6.
3. Пресет DNS роли `exit` ([dns.json](../../setup3ui/assets/presets/exit/dns.json)) использует стратегию по умолчанию `UseIP` (A + AAAA); при `AsIs` на `direct` правка одного `dns.json` не меняет выбор IPv4/IPv6 для исходящих соединений.
4. Сборка и применение роли `exit` ([roles.py](../../setup3ui/panel/roles.py), [role_state.py](../../setup3ui/panel/role_state.py), [role_apply.py](../../setup3ui/deploy/role_apply.py)) сейчас управляют только `routing` и `dns`, ограничиваясь проверкой, что `direct` — первый outbound.
5. Инбаунды [TCP REALITY](../../setup3ui/assets/templates/reality.json) и [Direct XHTTP REALITY](../../setup3ui/assets/templates/direct-xhttp.json) содержат `"sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true }`. Если VPN-клиент (например, TUN без FakeIP в сети с IPv6) передаёт на сервер уже резолвленный IPv6-адрес (literal IPv6) вместо домена, `routeOnly: true` использует извлечённый SNI только для правил маршрутизации, а в `direct` передаёт исходный IPv6-литерал — в обход стратегии `ForceIPv4v6`.

## Предложение

Реализовать для роли `exit` приоритет IPv4 при исходящих соединениях с сохранением доступа к IPv6-only ресурсам (вариант `ForceIPv4v6` + `sniffing.routeOnly: false`):

1. **Стратегия `ForceIPv4v6` для выхода `direct` на роли `exit`:**
   - Управлять стратегией разрешения доменов для `direct` (`freedom`) на роли `exit`, выставляя `ForceIPv4v6` при сохранении `finalRules` (блокировка `geoip:private`) и инварианта «`direct` — первый outbound».
   - Оставить `exit/dns.json` dual-stack (`UseIP`), чтобы все dual-stack домены (YouTube, Google, Gemini/Antigravity, OpenAI, Claude и др.) всегда резолвились и шли по IPv4, а редкие IPv6-only сайты продолжали открываться через fallback на IPv6 (без отката на системный DNS).
   - Встроить управление стратегией `direct` в жизненный цикл роли `exit` ([roles.py](../../setup3ui/panel/roles.py), [role_state.py](../../setup3ui/panel/role_state.py), [role_apply.py](../../setup3ui/deploy/role_apply.py)): отображение в `render`, отслеживание drift в `role-state.json` и `--force-role-conflicts`, проверку реальным Xray (`check_xray`), проверку работающего ядра (`verify_running_xray`) и штатный откат.

2. **`sniffing.routeOnly: false` на инбаундах роли `exit`:**
   - Для инбаундов роли `exit` (`TCP REALITY`, `Direct XHTTP REALITY`; CDN-шаблоны [selectel.json](../../setup3ui/assets/templates/selectel.json) и [yandex.json](../../setup3ui/assets/templates/yandex.json) уже не задают `routeOnly`, что эквивалентно `false`) выставлять `sniffing.routeOnly: false` при сохранении `enabled: true` и `destOverride: ["http", "tls", "quic"]`.
   - При получении literal IPv6 с TLS/HTTP/QUIC SNI Xray подменит цель на домен, после чего `direct` с `ForceIPv4v6` перерезолвит его в IPv4 (а для IPv6-only домена выполнит fallback на IPv6).
   - При чистой установке задавать `routeOnly: false` на создаваемых инбаундах `exit` ([inbounds.py](../../setup3ui/panel/inbounds.py)); при повторном применении (`install --config`) на действующем `exit` — обновлять `sniffing.routeOnly` на месте без пересоздания инбаундов и без потери ID, тегов, ключей REALITY, `shortId`, путей XHTTP, клиентов и привязок, с резервной копией и откатом.
   - Защита от SSRF сохраняется за счёт правила `geoip:private → blocked` в `routing` и `finalRules` в `direct`.

3. **Границы изменений:**
   - Входящий IPv6 сервера, SSH, AAAA-записи и выпуск сертификатов ACME HTTP-01 не затрагиваются; системный firewall и `sysctl` хоста не меняются.
   - Поведение ролей `panel`, `transit` и `none` не меняется.

## Проверки

- Unit-тесты: сборка шаблона `exit` (`roles.py`), drift-контроль (`role_state.py`), сверка `verify_running_xray` (`role_apply.py`), настройка и обновление `sniffing.routeOnly` на инбаундах `exit` (`inbounds.py`, `reconfigure.py`), валидация YAML (если будет добавлена настройка).
- Функциональные проверки CLI: `validate`, `render` на `exit`, повторное применение и `--force-role-conflicts`.
- Интеграционные тесты в Docker-песочнице Debian 13 с реальными 3x-ui и Xray:
  - `xray run -test` принимает итоговую конфигурацию `direct` на бинарнике Xray из актуального образа 3x-ui;
  - dual-stack цель по домену уходит по IPv4;
  - literal IPv6 с TLS SNI (при `routeOnly: false`) переписывается на домен и уходит по IPv4;
  - IPv6-only цель (только AAAA) продолжает открываться по IPv6;
  - `geoip:private` блокируется даже при подмене SNI;
  - повторное применение на существующем `exit` обновляет `sniffing.routeOnly` без пересоздания инбаундов и потери клиентов, а при сбое откатывается.
- Контрольная проверка на реальном `exit`-узле (по отдельному поручению): отсутствие `403` на YouTube `/youtubei/v1/player`, работа Google/Gemini/OpenAI/Claude, сохранность входящего IPv6 и ACME.

## Открытые вопросы

- Подтвердить на бинарнике Xray из образа 3x-ui v3.11.0 точное поддерживаемое поле стратегии для `freedom` (`targetStrategy` vs `streamSettings.sockopt.domainStrategy`).
- Определить, выносить ли стратегию `direct` в явный параметр YAML (например, `exit_direct_strategy`) или фиксировать её в профиле/пресете роли `exit`.
- Определить, обновлять ли при повторном применении на `exit` `sniffing.routeOnly` только у управляемых инбаундов или также у пользовательских инбаундов, добавленных вручную в GUI 3x-ui.
