# ADR-0001: Приоритет IPv4 (ForceIPv4v6) и routeOnly: false на роли exit

**Статус** Принято · **Дата** 2026-12-18 · **Фича** [F-003](../../features/exit-ipv4-priority/README.md)

На выходной ноде (`role: exit`) стратегия разрешения доменов для выхода `direct` (`freedom`) жёстко фиксируется в коде роли как `streamSettings.sockopt.domainStrategy: "ForceIPv4v6"` (подтверждённый на `Xray 26.11.9` / `3x-ui 3.12.0` каноничный синтаксис без предупреждений) без отдельного YAML-параметра (с сохранением `finalRules` для `geoip:private` и dual-stack `exit/dns.json`, чтобы редкие IPv6-only сайты продолжали открываться). На всех управляемых установщиком инбаундах роли `exit` (`TCP REALITY`, `Direct XHTTP REALITY`; у CDN-шаблонов `selectel.json` и `yandex.json` `routeOnly` уже не задан, что эквивалентно `false`) выставляется `sniffing.routeOnly: false`, чтобы запросы клиентов с literal IPv6 и TLS/HTTP/QUIC SNI переписывались на домен и перерезолвились `ForceIPv4v6` в IPv4.

## Рассмотренные альтернативы

- **Выносить стратегию `direct` в YAML-поле (`exit_direct_strategy`):** отклонено — лишняя настройка без практической потребности, поведение роли `exit` проще держать единым и предсказуемым.
- **Жёсткий IPv4-only (`ForceIPv4` + `ip: ["::/0"] → blocked`):** отклонено — ломает доступ к IPv6-only ресурсам.
- **Отдельный `direct-ipv4` только для `geosite:youtube`/`google`:** отклонено — требует постоянно поддерживать список доменов (OpenAI, Claude, Gemini/Antigravity, Cloudflare WAF и др.).
- **Отключение IPv6 на хосте (`sysctl`/`nftables`):** отклонено — ломает входящий IPv6 и выпуск сертификатов ACME HTTP-01 по AAAA-записям, а также нарушает границу проекта не менять системный firewall.

## Последствия

- Все dual-stack домены на `exit` уходят по IPv4, включая literal IPv6 от TUN-клиентов без FakeIP; IPv6-only сайты и входящий IPv6 сервера сохраняются.
- При повторном применении на действующей `exit`-ноде установщик обновляет `sniffing.routeOnly` на управляемых инбаундах на месте (без пересоздания инбаундов и потери ключей/клиентов), не трогая потенциальные ручные инбаунды из GUI.
- Защита от SSRF при `routeOnly: false` обеспечивается правилом `geoip:private → blocked` в `routing` и `finalRules` в `direct`.
