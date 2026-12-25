"""Load and normalize 3x-ui settings from role and user YAML files."""

import json
from pathlib import Path

from setup3ui.config import _load_yaml

SettingValue = bool | int | str

# Settings accepted by the 3x-ui AllSetting API (v3.13).
# https://github.com/MHSanaei/3x-ui/blob/v3.13.0/internal/web/entity/entity.go
MANAGED_FIELDS = frozenset("""
webListen webDomain webPort webCertFile webKeyFile webBasePath subListen subPort subPath subDomain
subCertFile subKeyFile subURI subJsonPath subJsonURI subClashPath subClashURI subThemeDir
""".split())
BOOLEAN_FIELDS = frozenset("""
discordBotBackup discordBotEnable externalTrafficInformEnable happLinkEnable ldapAutoCreate
ldapAutoDelete ldapEnable ldapInsecureSkipVerify ldapInvertFlag ldapUseTLS mcpEnable
publicIpv6Detect restartXrayOnClientDepleted restartXrayOnClientDisable smtpEnable
subCalendarExpireInclusive subClashAutoDetect subClashEnable subClashEnableRouting subClashRemoteDNS
subEnable subEnableRouting subEncrypt subHappAlwaysHwid subHappAutoConnect subHappAutoDetect
subHappExcludeApns subHappNoLimit subHappNotificationExpire subHappSubExpire subHideSettings
subHwidManualImportOnPage subHwidRejectWithConfig subIncyAppAutoDetect subIncyEnableRouting subInfoNodeEnable
subJsonAlwaysArray subJsonAutoDetect subJsonEnable subRateLimitEnable subShowIdentityOnAllLinks
tgBotBackup tgBotEnable twoFactorEnable wechatEnable wechatReportEnable
""".split())
INTEGER_FIELDS = frozenset("""
clientTrafficAlertMB clientTrafficAlertMinutes discordCpu discordMemory expireDiff externalTrafficInformInterval ldapDefaultExpiryDays
ldapDefaultLimitIP ldapDefaultTotalGB ldapPort nodeDownThreshold nodeTrafficFetchTimeout
outboundDownThreshold pageSize publicIpRefreshMinutes sessionMaxAge smtpCpu smtpMemory smtpPort
subRateLimit subUpdates tgCpu tgMemory trafficDiff warpUpdateInterval wechatCpu wechatMemory
""".split())
STRING_FIELDS = frozenset("""
datepicker discordAdminIds discordBotToken discordChannelId discordEnabledEvents discordLang
discordRunTime externalSubUserAgent externalTrafficInformURI inboundListOrder ipLimitAllowlist ldapBaseDN ldapBindDN
ldapFlagField ldapHost ldapInboundTags ldapPassword ldapSyncCron ldapTruthyValues ldapUserAttr
ldapUserFilter ldapVlessField networkTrafficInterface networkTrafficMode panelOutbound
publicIpv4Override publicIpv6Override realityScanCandidates remarkTemplate smtpEnabledEvents
smtpEncryptionType smtpFrom smtpFromName smtpHost smtpPassword smtpTo smtpUsername subAnnounce
subClashRules subClashUserAgentRegex subExpiredTemplate subHappAutoConnectType subHappColorProfile
subHappExcludeRoutes subHappFallbackUrl subHappLocalProxyAuth subHappNewUrl subHappPerAppList
subHappPerAppMode subHappPingType subHappProviderId subHappSubExpireButtonLink
subHappSubInfoButtonLink subHappSubInfoButtonText subHappSubInfoColor subHappSubInfoText
subHappTunMode subHappTunType subHostSortMode subIncyAnnounceUrl subIncyBannerBgColor
subIncyBannerButtonColor subIncyBannerButtonText subIncyBannerButtonUrl subIncyBannerText
subIncyFragmentInterval subIncyFragmentLength subIncyFragmentPackets subIncyFragmentationEnable
subIncyHideCheck subIncyHideUrl subIncyNoLimitEnabled subIncyNoisesDelay subIncyNoisesEnable
subIncyNoisesPacket subIncyNoisesType subIncyPerAppEnable subIncyPerAppList subIncyPerAppMode
subIncyPremiumUrl subIncyProfileDescription subIncyResolveDnsDomain subIncyResolveDnsIp
subIncyResolveEnable subIncyRoutingRules subIncySortOrder subIncySupportEmail subJsonDns
subJsonFinalMask subJsonMux subJsonObservatory subJsonRoutingRules subJsonRules
subJsonUserAgentRegex subProfileMode subProfileUrl subRoutingRules subSupportUrl subTitle
subTrafficDepletedTemplate tgBotAPIServer tgBotChatId tgBotProxy tgBotToken tgEnabledEvents tgLang
tgRunTime timeLocation trustedProxyCIDRs twoFactorToken wechatEnabledEvents wechatLang wechatMode
wechatRunTime wechatToken wechatWebhookURL
""".split())

REDACTED_FIELDS = frozenset({
    "tgBotToken", "twoFactorToken", "ldapPassword", "smtpPassword",
    "discordBotToken", "wechatWebhookURL", "wechatToken",
})
JSON_FIELDS = frozenset({"subJsonRoutingRules", "subJsonDns"})
INTEGER_RANGES = {
    "sessionMaxAge": (1, 525600),
    "publicIpRefreshMinutes": (0, 10080),
    "pageSize": (0, 1000),
    "expireDiff": (0, None),
    "trafficDiff": (0, 100),
    "smtpPort": (1, 65535),
    "ldapPort": (0, 65535),
    "outboundDownThreshold": (1, 100),
    "nodeDownThreshold": (1, 100),
    "subUpdates": (0, 525600),
    "subRateLimit": (1, 1000),
    "externalTrafficInformInterval": (5, 3600),
    "nodeTrafficFetchTimeout": (1, 30),
    **{f"{prefix}{metric}": (0, 100) for prefix in ("tg", "smtp", "wechat", "discord") for metric in ("Cpu", "Memory")},
    **{key: (0, None) for key in ("clientTrafficAlertMB", "clientTrafficAlertMinutes", "ldapDefaultTotalGB", "ldapDefaultExpiryDays", "ldapDefaultLimitIP", "warpUpdateInterval")},
}
CHOICES = {
    "inboundListOrder": ("id", "remark", "port", "protocol", "subSortIndex"),
    "subProfileMode": ("none", "builtin", "custom"),
    "subHostSortMode": ("inbound-first", "hosts-first"),
    "networkTrafficMode": ("legacy", "auto", "manual"),
}


def _encode_json(value: object, label: str) -> str:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a YAML mapping.")
    try:
        # Keep routing order in arrays. JSON object order has no effect on comparison.
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)
    except (ValueError, TypeError, RecursionError):
        raise ValueError(f"{label} must contain JSON-compatible data.") from None


def _validate_routing(value: dict[str, object], label: str) -> None:
    for name in ("DomainStrategy", "RemoteDNSDomain", "RemoteDNSIP", "DomesticDNSDomain", "DomesticDNSIP", "RouteOrder"):
        if name in value and not isinstance(value[name], str):
            raise ValueError(f"{label}.{name} must be a string.")
    for name in ("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp"):
        items = value.get(name)
        if name in value and (not isinstance(items, list) or not all(isinstance(item, str) for item in items)):
            raise ValueError(f"{label}.{name} must be a list of strings.")
    hosts = value.get("DnsHosts")
    if "DnsHosts" in value and (
        not isinstance(hosts, dict) or not all(isinstance(item, str) for item in hosts.values())
    ):
        raise ValueError(f"{label}.DnsHosts must map names to strings.")


def _setting(key: str, value: object, label: str) -> SettingValue:
    if key in MANAGED_FIELDS:
        raise ValueError(f"{label} is managed by the installer. Use config.yml for panel and subscription networking.")
    if key in JSON_FIELDS:
        if key == "subJsonDns" and value == "":
            return ""
        if key == "subJsonRoutingRules" and isinstance(value, dict):
            _validate_routing(value, label)
        return _encode_json(value, label)
    if key in BOOLEAN_FIELDS:
        if type(value) is not bool:
            raise ValueError(f"{label} must be true or false.")
        return value
    if key in INTEGER_FIELDS:
        if type(value) is not int:
            raise ValueError(f"{label} must be an integer.")
        minimum, maximum = INTEGER_RANGES.get(key, (-(2**63), 2**63 - 1))
        if value < minimum or value > (2**63 - 1 if maximum is None else maximum):
            limit = f"between {minimum} and {maximum}" if maximum is not None else f"at least {minimum}"
            raise ValueError(f"{label} must be {limit} and fit in a signed 64-bit integer.")
        return value
    if key not in STRING_FIELDS:
        raise ValueError(f"{label} is an unknown 3x-ui setting.")
    if not isinstance(value, str) or "\0" in value:
        raise ValueError(f"{label} must be a string without NUL characters.")
    if key in CHOICES and value not in CHOICES[key]:
        raise ValueError(f"{label} must be one of {', '.join(CHOICES[key])}.")
    if key in REDACTED_FIELDS and not value.strip():
        raise ValueError(f"{label} must be non-empty. Use the panel to clear stored credentials.")
    if key in {"subJsonUserAgentRegex", "subClashUserAgentRegex"}:
        value = value.strip()
    if key == "twoFactorToken":
        value = value.strip().rstrip("=").upper()
    return value


def read_xui_settings(path: Path) -> dict[str, SettingValue]:
    """Read one settings mapping without including its values in errors."""
    try:
        data = _load_yaml(path)
    except (OSError, UnicodeError):
        raise ValueError(f"Could not read 3x-ui settings file {path}.") from None
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{path}: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path}: 3x-ui settings must be a YAML mapping.")
    return {key: _setting(key, value, f"{path}: {key}") for key, value in data.items()}
