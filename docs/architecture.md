# Внутренняя архитектура easy-3x-ui («внутренняя кухня»)

Этот документ описывает внутреннее устройство узлов `panel`, `transit` и `exit`: какие поддомены и порты используются, как Caddy Layer 4 разделяет трафик на `:443` и `:8443`, где спрятаны локальные цели маскировки REALITY, в каком порядке работают правила маршрутизации Xray и как синхронизируется центральная панель.

Все доменные имена в примерах ниже — документационные (`example.org`, `ru1.example.org`, `en1.example.org`).

## Общая топология и маршруты клиента

```mermaid
flowchart LR
    Client["Клиент (VLESS)"]

    subgraph RU["Узел transit (RU) · Caddy L4 + Xray"]
        C443["Caddy :443 (L4 SNI + HTTPS)"]
        C8443["Caddy :8443 (L4 SNI)"]
        XrayRU["Xray Core (transit)"]
        DirectRU["direct (RU-сайты)"]
    end

    subgraph EN["Узлы exit (EN1, EN2, ...) · Caddy L4 + Xray"]
        EN1["exit: en1 (VLESS REALITY)"]
        EN2["exit: en2 (VLESS REALITY)"]
        WARP["Cloudflare WARP (WireGuard)"]
    end

    Panel["Узел panel (master)"]

    Client -->|"AUTO / AUTO WARP / #FLAG TRANSIT"| C443
    Client -->|"AUTO FAILBACK / #FLAG TRANSIT FAILBACK"| C8443
    Client -->|"DIRECT / DIRECT FAILBACK"| EN1

    C443 --> XrayRU
    C8443 --> XrayRU

    XrayRU -->|"category-ru, geoip:ru"| DirectRU
    XrayRU -->|"AUTO (balancer proxy)"| EN1
    XrayRU -->|"AUTO (balancer proxy)"| EN2
    XrayRU -->|"en1 TRANSIT (outboundTag)"| EN1
    XrayRU -->|"en2 TRANSIT (outboundTag)"| EN2
    XrayRU -->|"AUTO WARP (balancer proxy-warp)"| EN1
    EN1 -->|"user: ru1-warp"| WARP

    Panel -.->|"node-sync (HTTPS :443)"| C443
    Panel -.->|"node-sync (HTTPS :443)"| EN1
```

## Поддомены и DNS

Для работы всех ролей на одном домене узла (`<domain>`) используются фиксированные поддомены:

| Поддомен | Назначение | Где терминируется |
| --- | --- | --- |
| `master.<domain>` | Веб-панель 3x-ui (`panel_domain`) | Caddy `:443` → `127.0.0.1:2053` (или `panel_port`) |
| `gateway.<domain>` | Сервер подписок (`subscription_domain`) | Caddy `:443` → `127.0.0.1:2096` (или `subscription_port`) |
| `node.<domain>` | Origin для CDN XHTTP (`origin_domain`) | Caddy `:443` → `127.0.0.1:8080+` |
| `<domain>` (на `transit`) | `AUTO` и `AUTO FAILBACK` (локальный REALITY SNI) | Caddy `:443` L4 → `127.0.0.1:8444`, `:8443` L4 → `127.0.0.1:8446`; target → `127.0.0.1:9443` |
| `warp.<domain>` (на `transit`) | `AUTO WARP` (`warp_domain`) | Caddy `:443` L4 → `127.0.0.1:8445`; target → `127.0.0.1:9444` |
| `<exit-slug>.<domain>` (на `transit`) | `#FLAG TRANSIT` и `#FLAG TRANSIT FAILBACK` для конкретного `exit` | Caddy `:443` L4 → `127.0.0.1:8450+2i`, `:8443` L4 → `127.0.0.1:8451+2i`; target → `127.0.0.1:9450+i` |

Как формируется `<exit-slug>` по умолчанию:
1. Если адрес сервера в `transit.outbound_files[i]` — доменное имя (например, `en1.example.org`), берётся первая метка домена в нижнем регистре (`en1`).
2. Если адрес — IP или отсутствует, берётся санитизированный `tag` outbound-файла (`[a-z0-9-]`).
3. Если у двух `exit`-узлов совпадают первые метки (или нужно своё имя), slug и домен переопределяются через `pinned_exits[].slug` и `pinned_exits[].domain`.
4. При наличии wildcard-записи `*.<domain>` (CNAME или A/AAAA на узел `transit`) поддомены `warp.<domain>` и `<exit-slug>.<domain>` начинают резолвиться автоматически без ручного создания новых DNS-записей.

Порт `:80` открыт у Caddy для:
- ACME HTTP-01 выпуска и продления TLS-сертификатов (`disable_tlsalpn_challenge` включён, так как `:443` занят Layer 4);
- HTTP → HTTPS редиректа `308` (`http://<target-domain>` → `https://{host}{uri}`) **без** утечки внутреннего loopback-порта (`9443`, `9444`, `9450+`).

## Как устроен Caddy Layer 4 на `:443` и `:8443`

На `transit` с `https: caddy` все публичные подключения клиентов приходят только на два порта — **`:443`** и **`:8443`**. Ни один из внутренних портов Xray и ни одна локальная HTTPS-заглушка не слушают на `0.0.0.0`.

```mermaid
flowchart TD
    P443["Внешний порт :443"] --> L4_443["Caddy servers :443 · listener_wrappers.layer4"]
    L4_443 -->|"SNI = domain"| X8444["Xray 127.0.0.1:8444 (AUTO)"]
    L4_443 -->|"SNI = warp.domain"| X8445["Xray 127.0.0.1:8445 (AUTO WARP)"]
    L4_443 -->|"SNI = slug.domain"| X8450["Xray 127.0.0.1:8450+2i (#FLAG TRANSIT)"]
    L4_443 -->|"Остальные (master / gateway / node)"| CaddyHTTPS["Caddy TLS + HTTP reverse_proxy"]

    X8444 -->|"REALITY target (не-клиент / проба)"| L9443["Caddy 127.0.0.1:9443 (/srv)"]
    X8445 -->|"REALITY target (не-клиент / проба)"| L9444["Caddy 127.0.0.1:9444 (/srv)"]
    X8450 -->|"REALITY target (не-клиент / проба)"| L9450["Caddy 127.0.0.1:9450+i (/srv)"]

    P8443["Внешний порт :8443"] --> L4_8443["Caddy layer4 :8443"]
    L4_8443 -->|"SNI = domain (или external reality_sni)"| X8446["Xray 127.0.0.1:8446 (AUTO FAILBACK)"]
    L4_8443 -->|"SNI = slug.domain"| X8451["Xray 127.0.0.1:8451+2i (#FLAG TRANSIT FAILBACK)"]
    L4_8443 -->|"Чужой SNI"| Drop["Закрытие соединения без TLS-утечки"]

    X8446 -->|"REALITY target"| L9443
    X8451 -->|"REALITY target"| L9450
```

### Маршрутизация `:443`

В `Caddyfile` блок `servers :443` использует `listener_wrappers { layer4 { ... } tls }`:
1. `@reality tls sni <reality_sni_names>` → `proxy tcp/127.0.0.1:8444` (`AUTO`).
2. `@reality_warp tls sni warp.<domain>` → `proxy tcp/127.0.0.1:8445` (`AUTO WARP`, если `warp_inbound: true`).
3. `@reality_pinned_<i> tls sni <slug>.<domain>` → `proxy tcp/127.0.0.1:<8450 + 2*i>` (`#FLAG TRANSIT`).
4. Всё остальное передаётся встроенному `tls`-обработчику Caddy: `master.<domain>` (панель), `gateway.<domain>` (подписки), `node.<domain>` (CDN XHTTP).

### Мультиплексирование `:8443`

Когда включены `direct_xhttp: true` и `pinned_exits_enabled: true` на `transit` с Caddy, порт `:8443` переводится из Xray в глобальный блок `layer4 { :8443 { ... } }` Caddy:
1. `@xhttp_auto tls sni <reality_sni_names>` → `proxy tcp/127.0.0.1:8446` (`AUTO FAILBACK`).
2. `@xhttp_pinned_<i> tls sni <slug>.<domain>` → `proxy tcp/127.0.0.1:<8451 + 2*i>` (`#FLAG TRANSIT FAILBACK`).
3. Соединения с неизвестным SNI не попадают на веб-сайт и не отдают чужой сертификат.
4. На узле `exit` (и в одиночных/Certbot-конфигурациях) `:8443` по-прежнему слушается напрямую Xray (`in-8443-xhttp`).

### Локальные loopback-цели маскировки REALITY

Чтобы REALITY выглядел как обычный HTTPS-сайт с настоящим доверенным сертификатом (Let's Encrypt / Pebble) и отдавал статику `/srv` (`www/`), но не конфликтовал с `listener_wrappers` на `:443`:
- Для `<domain>` поднимается внутренний HTTPS-сайт `https://<domain>:9443` с `bind 127.0.0.1`.
- Для `warp.<domain>` — `https://warp.<domain>:9444` с `bind 127.0.0.1`.
- Для каждого `<exit-slug>.<domain>` — `https://<exit-slug>.<domain>:<9450 + i>` с `bind 127.0.0.1`.
- Xray на `transit` в `realitySettings.target` указывает на `127.0.0.1:<порт>`, а в `serverNames` — на соответствующий домен.
- Если `reality_sni_mode: external` (внешний SNI для `AUTO`), `#FLAG TRANSIT` и `AUTO WARP` всё равно используют собственные локальные loopback-цели для своих поддоменов.

### Двухфазное обновление (staging) и миграция `:8443`

При переключении режимов, добавлении WARP или новых `exit`-узлов `reconfigure` выполняет двухфазный reload Caddy:
1. **Фаза 1 (staging):** Caddyfile пересобирается со старой L4-конфигурацией + временными локальными сайтами `127.0.0.1:9443` / `9444` / `9450+i`. Caddy перезагружается и получает ACME-сертификаты через `:80` ещё до того, как Xray начнёт ссылаться на эти локальные цели.
2. **Фаза 2 (Xray + `:8443` handoff):** обновляются инбаунды и шаблон Xray (для `AUTO FAILBACK` при миграции с прямой привязки `*:8443` меняется `listen: "127.0.0.1"`, `port: 8446`). Установщик ждёт освобождения `*:8443` процессом Xray, затем записывает финальный `Caddyfile` и перезагружает Caddy.
3. **Откат:** при любой ошибке панель останавливается, восстанавливается снимок `db/x-ui.db` и `Caddyfile`, Caddy перезагружается (освобождая `:8443`), и панель запускается вновь.

## Карта портов

### Узел `transit` (`RU`, Caddy + F-005)

| Порт | Bind | Владелец | Назначение | Тег инбаунда по умолчанию |
| --- | --- | --- | --- | --- |
| `80` | `0.0.0.0` | Caddy | ACME HTTP-01 + редирект `308` на HTTPS | — |
| `443` | `0.0.0.0` | Caddy L4 / HTTPS | Вход TCP REALITY, панель, подписки, CDN | — |
| `8443` | `0.0.0.0` | Caddy L4 | Вход XHTTP REALITY (`AUTO FAILBACK` + `#FLAG TRANSIT FAILBACK`) | — |
| `2053` | `127.0.0.1` | 3x-ui | Веб-панель (за Caddy) | — |
| `2096` | `127.0.0.1` | 3x-ui | Сервер подписок (за Caddy) | — |
| `8444` | `127.0.0.1` | Xray | `🇪🇺 AUTO сервер` (TCP REALITY) | `in-8444-tcp` |
| `8445` | `127.0.0.1` | Xray | `🇪🇺 AUTO WARP сервер` (TCP REALITY) | `in-8445-tcp-warp` |
| `8446` | `127.0.0.1` | Xray | `🇪🇺 AUTO FAILBACK сервер` (XHTTP REALITY) | `in-8446-xhttp` |
| `8450 + 2i` | `127.0.0.1` | Xray | `#FLAG TRANSIT сервер` для `exit[i]` (TCP REALITY) | `in-8450-tcp-<slug>` |
| `8451 + 2i` | `127.0.0.1` | Xray | `#FLAG TRANSIT FAILBACK сервер` для `exit[i]` (XHTTP REALITY) | `in-8451-xhttp-<slug>` |
| `9443` | `127.0.0.1` | Caddy | Локальная TLS-цель для `AUTO` (`<domain>`) | — |
| `9444` | `127.0.0.1` | Caddy | Локальная TLS-цель для `AUTO WARP` (`warp.<domain>`) | — |
| `9450 + i` | `127.0.0.1` | Caddy | Локальная TLS-цель для `exit[i]` (`<slug>.<domain>`) | — |

### Узел `exit` (`EN`, Caddy)

| Порт | Bind | Владелец | Назначение | Тег инбаунда по умолчанию |
| --- | --- | --- | --- | --- |
| `80`, `443` | `0.0.0.0` | Caddy | ACME, панель, подписки, TCP REALITY L4 | — |
| `8443` | `0.0.0.0` | Xray | `#FLAG DIRECT FAILBACK сервер` (`enable: false`, `excludeFromSub: true`) | `in-8443-xhttp` |
| `8444` | `127.0.0.1` | Xray | `#FLAG DIRECT сервер` (TCP REALITY, `enable: true`, `excludeFromSub: true`) | `in-8444-tcp` |
| `2053`, `2096` | `127.0.0.1` | 3x-ui | Панель и подписки | — |

## Порядок правил маршрутизации Xray (`routing.rules`)

### На `transit` (`domainStrategy: "IPOnDemand"`)

Правила проверяются сверху вниз (первое совпадение выигрывает):

1. `inboundTag: ["api"]` → `outboundTag: "api"` (служебный API 3x-ui).
2. *(Только в фазе `blocked` или при отсутствии `outbound`)*:
   - `inboundTag: [<regular>]` → `blocked` (`easy-3x-ui-transit-block`),
   - `inboundTag: ["in-8445-tcp-warp"]` → `blocked` (`easy-3x-ui-transit-warp-block`),
   - `inboundTag: ["in-8450-tcp-<slug>", "in-8451-xhttp-<slug>"]` → `blocked` (`easy-3x-ui-transit-pinned-block-<id>`).
3. `ip: ["geoip:private"]` → `blocked`.
4. `protocol: ["bittorrent"]` → `blocked`.
5. `inboundTag: ["transit-dns-direct"]` → `direct`, `inboundTag: ["transit-dns-proxy"]` → `balancerTag: "proxy"`.
6. **Правила `ru-blocked` с привязкой к конкретному `inboundTag`** (генерируются установщиком **до** общего правила `ru-blocked → proxy`):
   - для `AUTO WARP`: `inboundTag: ["in-8445-tcp-warp"]`, `domain: ["ext:geosite_RU.dat:ru-blocked"]` → `balancerTag: "proxy-warp"` (`easy-3x-ui-transit-warp-ru-blocked`);
   - для каждого `exit[i]`: `inboundTag: ["in-8450-tcp-<slug>", "in-8451-xhttp-<slug>"]`, `domain: ["ext:geosite_RU.dat:ru-blocked"]` → `outboundTag: "<exit-tag>"` (`easy-3x-ui-transit-pinned-ru-blocked-<id>`).
7. Общее правило `domain: ["ext:geosite_RU.dat:ru-blocked"]` → `balancerTag: "proxy"` (для `AUTO` и `AUTO FAILBACK`).
8. Общие российские правила (работают для **всех** инбаундов `transit`, включая `AUTO WARP` и `#FLAG TRANSIT`):
   - `domain: ["ext:geosite_RU.dat:ru-available-only-inside"]` → `direct`
   - `domain: ["geosite:category-ru"]` → `direct`
   - `ip: ["geoip:ru"]` → `direct`
9. Ручные пользовательские правила из панели (если есть).
10. **Терминальные правила по умолчанию** (для всего остального зарубежного трафика):
    - `AUTO` + `AUTO FAILBACK`: `inboundTag: ["in-8444-tcp", "in-8446-xhttp"]` → `balancerTag: "proxy"` (`leastPing` по всем `transit.outbound_files`, `fallbackTag: "blocked"`).
    - `AUTO WARP`: `inboundTag: ["in-8445-tcp-warp"]` → `balancerTag: "proxy-warp"` (`leastPing` по `transit.warp_outbound_files`, `fallbackTag: "blocked"`).
    - Каждый `#FLAG TRANSIT` + `#FLAG TRANSIT FAILBACK`: `inboundTag: ["in-8450-tcp-<slug>", "in-8451-xhttp-<slug>"]` → `outboundTag: "<exit-tag>"` (`easy-3x-ui-transit-pinned-route-<id>`).

Такой порядок гарантирует:
- российские ресурсы открываются напрямую с `RU`-сервера даже при выборе `#FLAG TRANSIT` или `AUTO WARP`;
- заблокированные в РФ ресурсы (`ru-blocked`) на `#FLAG TRANSIT` никогда не перехватываются общим балансировщиком `proxy`, а идут строго через выбранный `exit`;
- при отсутствии целевого outbound трафик блокируется fail-closed и не утекает через `direct` транзита.

### На `exit` (`domainStrategy: "IPIfNonMatch"`)

- Первый outbound `direct` (`freedom`) настроен с `streamSettings.sockopt.domainStrategy: "ForceIPv4v6"` (приоритет IPv4 с fallback на IPv6; [ADR-0001](adr/0001-exit-direct-ipv4-priority.md)).
- Все управляемые инбаунды на `exit` используют `sniffing.routeOnly: false` (корректная маршрутизация и при literal IPv6).
- Если включён `warp: true`, добавляется outbound `warp` (WireGuard) и терминальное правило `user: [<warp_exit_client.name>]` → `outboundTag: "warp"` (по умолчанию `warp-<node>`), а служебный клиент `exit_client` (`transit-<node>`) идёт в `direct` ([ADR-0002](adr/0002-exit-warp-transit-route.md), [ADR-0007](adr/0007-exit-service-client-node-scoped-defaults.md)).

## Состояние `DIRECT`- и `FAILBACK`-инбаундов по умолчанию

Согласно [ADR-0003](adr/0003-transit-pinned-exits-and-failback-defaults.md) и [ADR-0005](adr/0005-exclude-direct-and-failback-from-subscriptions.md):

| Профиль | Узел | `enable` | `excludeFromSub` | Настройки YAML |
| --- | --- | --- | --- | --- |
| `🇪🇺 AUTO сервер` (`:443`) | `transit` | `true` (включён) | `false` (в подписке) | `reality: true` |
| `🇪🇺 AUTO FAILBACK сервер` (`:8443`) | `transit` | `true` (включён) | `false` (в подписке) | `direct_xhttp_enabled: true`, `direct_xhttp_exclude_from_sub: false` |
| `🇪🇺 AUTO WARP сервер` (`:443`) | `transit` | `true` (включён) | `false` (в подписке) | `warp_inbound: true` |
| `#FLAG TRANSIT сервер` (`:443`) | `transit` | `true` (включён) | `false` (в подписке) | `pinned_exits_enabled: true` |
| `#FLAG TRANSIT FAILBACK сервер` (`:8443`) | `transit` | **`false` (выключен)** | **`true` (скрыт)** | `pinned_exits_failback_enabled: false`, `pinned_exits_failback_exclude_from_sub: true` |
| `#FLAG DIRECT сервер` (`:443`) | `exit` | `true` (включён) | **`true` (скрыт)** | `reality: true`, `reality_exclude_from_sub: true` |
| `#FLAG DIRECT FAILBACK сервер` (`:8443`) | `exit` | **`false` (выключен)** | **`true` (скрыт)** | `direct_xhttp_enabled: false`, `direct_xhttp_exclude_from_sub: true` |

`#FLAG DIRECT сервер` на `exit` остаётся включённым (`enable: true`), так как на него выходят служебные клиенты `ru1-transit` и `ru1-warp` с `transit`, но исключён из клиентских подписок (`excludeFromSub: true`; экспорт outbound через `panel/api/clients/links/...` продолжает работать). Чтобы опубликовать `#FLAG DIRECT` в подписки, достаточно снять `excludeFromSub` в 3x-ui (или задать `reality_exclude_from_sub: false`). Для публикации `DIRECT FAILBACK` или `#FLAG TRANSIT FAILBACK` нужно и включить `enable`, и снять `excludeFromSub`.

## Синхронизация с центральной панелью (`panel`)

Центральная панель (`role: panel`) подключает `transit` и `exit` через `panel_nodes` (`node add` / `install --config`) и автоматически определяет публичные `Hosts` через `node-sync` API узлов (`F-008`), а при необходимости допускает явные переопределения в `subscription_hosts`:
- `panel_nodes` с `inbounds: ["all"]` автоматически подтягивает все локальные инбаунды с `transit` и `exit`, сохраняя флаги `enable` и `excludeFromSub` (скрытые/выключенные `DIRECT` и `FAILBACK` не попадают в клиентские подписки).
- Команда `setup-3x-ui node sync [--name <node>]` синхронизирует инбаунды и обновляет `Hosts` всех (или выбранного) узлов из `panel_nodes`, не затрагивая ручные инбаунды и привязки клиентов.
- `subscription_hosts` (при ручном переопределении портов/адреса) или автообнаружение на `master` для `transit` с F-005 задаёт:
  - `tcp_inbound_port: 8444`, `tcp_port: 443`;
  - `xhttp_inbound_port: 8446`, `xhttp_port: 8443`;
  - `warp_inbound_port: 8445`, `warp_port: 443` (если включён WARP);
  - `pinned_tcp_inbound_ports: [8450, ...]` (публикуются с `tcp_port: 443`);
  - `pinned_xhttp_inbound_ports: [8451, ...]` (публикуются с `xhttp_port: 8443`).
  - Для выделенных транзитных инбаундов (`pinned_*`) Host `remark` автоматически формируется в виде `<transit>→<exit-slug>` (например, `ru1→en1`, `ru1→en2`), чтобы профили разных `exit`-нод в одной стране различались в подписке без ручных переопределений ([ADR-0006](adr/0006-pinned-transit-host-remark-format.md)).
- Пользовательских клиентов на `master` при добавлении новых инбаундов нужно привязать к этим инбаундам (служебные клиенты `ru1-transit` и `ru1-warp` на `exit` не привязываются к пользовательским подпискам).
