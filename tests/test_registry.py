"""Tests for the plugin registry and auto-discovery.

No network calls. The registry is the source of truth for the menu
and the CLI, so these tests guard the 60-tool contract.
"""

from isf.plugins import MENU_ORDER, Plugin, get_plugin, get_plugins

EXPECTED_SLUGS = {
    "ip-ping", "port-scan", "dns-lookup", "header-analyzer",
    "dns-timing", "ip-version", "net-quality",
    "ip-tracker", "my-ip", "phone-info", "username-search", "whois",
    "dorking", "exif-analyze", "username-osint",
    "url-scan", "admin-finder", "subdomain-finder", "ssl-info",
    "tech-detect", "cors-check", "open-redirect",
    "vuln-scan", "sqli-xss",
    "md5", "sha256", "password-gen", "base64", "mac-lookup",
    "hash-id", "jwt-decode", "pass-audit",
    "sysinfo", "vpn-check",
    "rat-detect", "apk-analyze", "net-monitor",
    "c2-ioc", "device-audit", "forensic-log",
    "quarantine",
    "adv-sqli", "adv-xss", "adv-csrf", "adv-idor", "adv-ssrf",
    "adv-ssti", "adv-traversal", "adv-smuggling", "adv-misconfig",
    "adv-api",
    "spiderfoot", "subdomain-discovery", "dns-enum", "whois-intel",
    "ip-intel", "email-intel", "ssl-discovery", "osint-report",
    "osint-export",
}

EXPECTED_CATEGORIES = {
    "Network Scanner", "OSINT", "Web Utilities",
    "Security Utilities", "System Info",
    "Android Security & Malware Intelligence",
    "Advanced Web Security",
    "Advanced Information Gathering",
}


def test_exactly_60_tools_registered():
    plugins = get_plugins()
    assert len(plugins) == 60


def test_all_expected_slugs_present():
    slugs = {p.slug for p in get_plugins()}
    assert slugs == EXPECTED_SLUGS


def test_slugs_are_unique():
    plugins = get_plugins()
    assert len({p.slug for p in plugins}) == len(plugins)


def test_every_plugin_has_run_function_and_metadata():
    for plugin in get_plugins():
        assert callable(plugin.run), plugin.slug
        assert plugin.name, plugin.slug
        assert plugin.description, plugin.slug
        assert plugin.category in EXPECTED_CATEGORIES, plugin.slug
        assert isinstance(plugin.cli_flags, list), plugin.slug


def test_menu_order_covers_every_slug_once():
    assert len(MENU_ORDER) == 60
    assert set(MENU_ORDER) == EXPECTED_SLUGS


def test_menu_order_matches_registry_order():
    slugs = [p.slug for p in get_plugins()]
    assert slugs == list(MENU_ORDER)


def test_get_plugin_by_slug():
    plugin = get_plugin("port-scan")
    assert plugin is not None
    assert isinstance(plugin, Plugin)
    assert plugin.name == "Port Scanner"
    assert "--ports" in plugin.cli_flags
    assert "--top100" in plugin.cli_flags


def test_get_plugin_unknown_slug_returns_none():
    assert get_plugin("does-not-exist") is None


def test_categories_appear_in_v4_order():
    seen: list[str] = []
    for plugin in get_plugins():
        if plugin.category not in seen:
            seen.append(plugin.category)
    assert seen == [
        "Network Scanner", "OSINT", "Web Utilities",
        "Security Utilities", "System Info",
        "Android Security & Malware Intelligence",
        "Advanced Web Security",
        "Advanced Information Gathering",
    ]


def test_new_tools_are_registered():
    for slug in ("hash-id", "jwt-decode", "whois", "tech-detect",
                 "cors-check", "open-redirect"):
        assert get_plugin(slug) is not None, slug


def test_ethical_power_tools_are_registered():
    for slug, category in (
        ("vuln-scan", "Web Utilities"),
        ("dorking", "OSINT"),
        ("exif-analyze", "OSINT"),
        ("username-osint", "OSINT"),
        ("sqli-xss", "Web Utilities"),
        ("pass-audit", "Security Utilities"),
    ):
        plugin = get_plugin(slug)
        assert plugin is not None, slug
        assert plugin.category == category, slug


def test_android_tools_are_registered():
    for slug in ("rat-detect", "apk-analyze", "net-monitor",
                 "c2-ioc", "device-audit", "forensic-log",
                 "quarantine"):
        plugin = get_plugin(slug)
        assert plugin is not None, slug
        assert plugin.category == "Android Security & Malware Intelligence", slug
