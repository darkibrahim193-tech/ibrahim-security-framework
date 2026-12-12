"""ISF OSINT plugins: IP tracker, my IP, phone info, username search.

``parse_phone_basic`` is the pure fallback used when the optional
``phonenumbers`` library is not installed; the full path uses
``phonenumbers`` when it is available.
"""

from __future__ import annotations

import re
import socket
from typing import Optional

import requests

# phonenumbers is loaded lazily, only when the Phone Info tool
# actually runs: importing it eagerly costs hundreds of ms and
# ~100 MiB RSS on a phone, for one tool out of 41. It stays
# optional at runtime (built-in fallback below).
_phonenumbers_cache: Optional[tuple] = None


def _load_phonenumbers():
    """Import phonenumbers on first use; None when unavailable."""
    global _phonenumbers_cache
    if _phonenumbers_cache is None:
        try:
            import phonenumbers
            from phonenumbers import carrier as pn_carrier
            from phonenumbers import geocoder as pn_geocoder
            from phonenumbers import timezone as pn_timezone
            _phonenumbers_cache = (phonenumbers, pn_carrier,
                                   pn_geocoder, pn_timezone)
        except ImportError:
            _phonenumbers_cache = (None, None, None, None)
    return _phonenumbers_cache

from isf.core.report import ToolResult
from isf.core.utils import (
    SSRFBlockedError,
    escape_markup,
    get_public_ip, get_session, ip_api_lookup_detailed,
    is_valid_ipv4, safe_fetch,
)
from isf.plugins import Plugin, ToolContext

COUNTRY_CODES = {
    "880": "Bangladesh",
    "91": "India",
    "92": "Pakistan",
    "1": "USA / Canada",
    "44": "United Kingdom",
    "61": "Australia",
    "81": "Japan",
    "82": "South Korea",
    "33": "France",
    "49": "Germany",
    "7": "Russia / Kazakhstan",
    "971": "UAE",
    "966": "Saudi Arabia",
    "20": "Egypt",
    "234": "Nigeria",
    "27": "South Africa",
}

BD_OPERATORS = {
    "13": "Grameenphone", "14": "Banglalink", "15": "Teletalk",
    "16": "Robi", "17": "Grameenphone", "18": "Robi", "19": "Banglalink",
}


def parse_phone_basic(number: str) -> dict[str, str]:
    """Validate a phone number and guess country/operator (pure function).

    Used when ``phonenumbers`` is not installed. Returns a dict with
    ``valid`` ("yes"/"no"), ``digits``, ``country`` and ``operator``.
    """
    clean = re.sub(r"[\s\-()]", "", (number or "").strip())
    result: dict[str, str] = {"valid": "no", "digits": clean, "country": "", "operator": ""}
    if not re.match(r"^\+?[1-9]\d{7,14}$", clean):
        return result
    digits = clean.lstrip("+")
    result["valid"] = "yes"
    result["digits"] = digits
    for code in sorted(COUNTRY_CODES, key=len, reverse=True):
        if digits.startswith(code):
            result["country"] = "{} (+{})".format(COUNTRY_CODES[code], code)
            break
    if digits.startswith("880") and len(digits) == 13:
        prefix = digits[3:5]
        if prefix in BD_OPERATORS:
            result["operator"] = "{} (Bangladesh)".format(BD_OPERATORS[prefix])
    return result


def _ip_api_lookup(ctx: ToolContext, ip: str) -> Optional[dict]:
    """Query ip-api.com (fallback ipwho.is) for one IP; returns the
    normalized dict or None.

    Thin wrapper around the shared ``ip_api_lookup_detailed`` in
    core/utils — it only adds the friendly console messages. On
    failure the exact reason is printed (e.g. "rejected (HTTP 403)")
    instead of the old misleading "no internet?".
    """
    result = ip_api_lookup_detailed(ip, timeout=ctx.timeout)
    if result["data"] is None:
        error = result["error"] or {}
        ctx.console.print(
            "[red][!] Lookup failed: {}[/red]".format(
                escape_markup(error.get("detail", "unknown error")))
        )
    return result["data"]


def run_ip_tracker(ctx: ToolContext) -> Optional[ToolResult]:
    """[05] Fetch geolocation info for an IP address (ip-api.com, fallback ipwho.is).

    Every field is shown: a field the service did not return is shown as
    "not available" (unavailable information), which is different from a
    lookup failure (no result at all). The "Source" row says which
    service answered.
    """
    ip = ctx.target or ctx.ask("\n[?] Enter IP address to track: ", key="target")
    ip = (ip or "").strip()
    if not is_valid_ipv4(ip):
        ctx.console.print("[red][!] Invalid IPv4 address (octets must be 0-255).[/red]")
        return None
    if not ctx.require_authorization(ip):
        return None
    ctx.console.print("[cyan][*] Looking up {} ...[/cyan]".format(escape_markup(ip)))
    data = _ip_api_lookup(ctx, ip)
    if data is None:
        return None
    fields = [
        ("IP", data.get("query")), ("Country", data.get("country")),
        ("Country Code", data.get("countryCode")), ("Region", data.get("regionName")),
        ("City", data.get("city")), ("ZIP", data.get("zip")),
        ("Timezone", data.get("timezone")), ("ISP", data.get("isp")),
        ("Organization", data.get("org")), ("AS", data.get("as")),
        ("Latitude", data.get("lat")), ("Longitude", data.get("lon")),
    ]
    rows = [{"label": label,
             "value": str(value) if value not in (None, "") else "not available"}
            for label, value in fields]
    rows.append({"label": "Provider",
                 "value": str(data.get("source") or "not available")})
    if data.get("lat") is not None and data.get("lon") is not None:
        rows.append({"label": "Map",
                     "value": "https://www.google.com/maps?q={},{}".format(data.get("lat"), data.get("lon"))})
    place = ", ".join(str(v) for v in (data.get("city"), data.get("country"))
                      if v not in (None, ""))
    provider = data.get("source") or "not available"
    summary = "Geolocation for {}: {}. (Provider: {})".format(
        ip, place or "location not available", provider)
    return ToolResult("ip-tracker", "IP Tracker", ip, rows, summary,
                      {"provider": provider, "source": provider})


def run_my_ip(ctx: ToolContext) -> Optional[ToolResult]:
    """[06] Show local and public IP information."""
    if not ctx.require_authorization("your own public IP (lookup via ipwho.is / ip-api.com)"):
        return None
    rows: list[dict[str, str]] = []
    try:
        hostname = socket.gethostname()
        rows.append({"label": "Hostname", "value": hostname})
        try:
            rows.append({"label": "Local IP", "value": socket.gethostbyname(hostname)})
        except socket.gaierror:
            rows.append({"label": "Local IP", "value": "could not resolve"})
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("8.8.8.8", 80))
                rows.append({"label": "LAN IP", "value": sock.getsockname()[0]})
        except OSError:
            pass
    except OSError as exc:
        ctx.console.print("[red][!] Error: {}[/red]".format(escape_markup(exc)))
        return None
    ctx.console.print("[cyan][*] Fetching public IP ...[/cyan]")
    public_ip = get_public_ip()
    if not public_ip:
        ctx.console.print("[red][!] Could not determine public IP (no internet?).[/red]")
        return ToolResult("my-ip", "My IP Info", "", rows, "Public IP could not be determined.")
    rows.append({"label": "Public IP", "value": public_ip})
    data = _ip_api_lookup(ctx, public_ip)
    if data:
        for label, key in (("Country", "country"), ("City", "city"), ("ISP", "isp")):
            value = data.get(key)
            rows.append({"label": label,
                         "value": str(value) if value not in (None, "") else "not available"})
        rows.append({"label": "Provider",
                     "value": str(data.get("source") or "not available")})
    return ToolResult("my-ip", "My IP Info", public_ip, rows,
                      "Your public IP is {}.".format(public_ip))


def run_phone_info(ctx: ToolContext) -> Optional[ToolResult]:
    """[07] Phone number info: country, carrier, line type, timezone."""
    number = ctx.target or ctx.ask(
        "\n[?] Enter phone number (e.g. +8801XXXXXXXXX): ", key="target"
    )
    number = (number or "").strip()
    if not number:
        ctx.console.print("[red][!] No number entered.[/red]")
        return None
    if not re.match(r"^\+?[0-9\s\-()]{7,20}$", number):
        ctx.console.print("[red][!] Invalid format. Use international format, e.g. +8801XXXXXXXXX[/red]")
        return None
    if not ctx.require_authorization(number):
        return None
    phonenumbers, pn_carrier, pn_geocoder, pn_timezone = \
        _load_phonenumbers()
    if phonenumbers is not None:
        try:
            parsed = phonenumbers.parse(number, None)
        except phonenumbers.NumberParseException:
            ctx.console.print("[red][!] Invalid format. Use international format, e.g. +8801XXXXXXXXX[/red]")
            return None
        region = pn_geocoder.description_for_number(parsed, "en") or ""
        country = pn_geocoder.country_name_for_number(parsed, "en") or region
        carrier_name = pn_carrier.name_for_number(parsed, "en") or "unknown"
        number_type = phonenumbers.number_type(parsed)
        type_names = {
            phonenumbers.PhoneNumberType.MOBILE: "Mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE: "Fixed line",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed or mobile",
            phonenumbers.PhoneNumberType.VOIP: "VoIP",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "Premium rate",
            phonenumbers.PhoneNumberType.TOLL_FREE: "Toll free",
        }
        zones = pn_timezone.time_zones_for_number(parsed)
        rows = [
            {"label": "Number", "value": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)},
            {"label": "Valid", "value": "Yes" if phonenumbers.is_valid_number(parsed) else "No"},
            {"label": "Possible", "value": "Yes" if phonenumbers.is_possible_number(parsed) else "No"},
            {"label": "Country", "value": country},
            {"label": "Region", "value": region},
            {"label": "Carrier", "value": carrier_name},
            {"label": "Line type", "value": type_names.get(number_type, "Unknown")},
            {"label": "Timezone", "value": ", ".join(zones) if zones else "unknown"},
            {"label": "Country code", "value": "+{}".format(parsed.country_code)},
        ]
        return ToolResult("phone-info", "Phone Info", number, rows,
                          "Phone number parsed with phonenumbers.")
    ctx.console.print(
        "[yellow][!] Built-in phone check active.[/yellow]\n"
        "[dim]For the full check, install phonenumbers inside "
        "your virtual environment: pip install phonenumbers[/dim]"
    )
    basic = parse_phone_basic(number)
    if basic["valid"] != "yes":
        ctx.console.print("[red][!] Invalid format. Use international format, e.g. +8801XXXXXXXXX[/red]")
        return None
    rows = [
        {"label": "Number", "value": "+" + basic["digits"]},
        {"label": "Valid", "value": "Yes"},
        {"label": "Digits", "value": str(len(basic["digits"]))},
        {"label": "Country", "value": basic["country"] or "Unknown country code"},
    ]
    if basic["operator"]:
        rows.append({"label": "Operator", "value": basic["operator"]})
    return ToolResult("phone-info", "Phone Info", number, rows,
                      "Built-in phone check complete - country and operator identified.")


def run_username_search(ctx: ToolContext) -> Optional[ToolResult]:
    """[08] Check if a username exists on GitHub."""
    username = ctx.target or ctx.ask("\n[?] Enter username to search: ", key="target")
    username = (username or "").strip()
    if not username:
        ctx.console.print("[red][!] No username entered.[/red]")
        return None
    if not re.match(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$", username):
        ctx.console.print("[red][!] Invalid GitHub username format.[/red]")
        return None
    if not ctx.require_authorization(username):
        return None
    ctx.console.print("[cyan][*] Checking GitHub for '{}' ...[/cyan]".format(escape_markup(username)))
    session = get_session(timeout=ctx.timeout)
    try:
        # Fixed GitHub API host, fetched through the SSRF guard.
        response = safe_fetch(
            session, "https://api.github.com/users/{}".format(username),
            timeout=ctx.timeout)
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    except requests.exceptions.ConnectionError:
        ctx.console.print("[red][!] No internet connection.[/red]")
        return None
    except requests.exceptions.Timeout:
        ctx.console.print("[red][!] Request timed out.[/red]")
        return None
    except requests.RequestException as exc:
        ctx.console.print("[red][!] Request failed: {}[/red]".format(escape_markup(exc)))
        return None
    finally:
        try:
            session.close()
        except Exception:
            pass
    if response.status_code == 404:
        return ToolResult("username-search", "Username Search (GitHub)", username,
                          [{"label": "Username", "value": username},
                           {"label": "Exists", "value": "No"}],
                          "Username '{}' does NOT exist on GitHub.".format(username))
    if response.status_code == 403:
        ctx.console.print("[yellow][!] GitHub API rate limit reached. Try again later.[/yellow]")
        return None
    try:
        response.raise_for_status()
        data = response.json()
    except (requests.RequestException, ValueError) as exc:
        ctx.console.print("[red][!] Error: {}[/red]".format(escape_markup(exc)))
        return None
    fields = [
        ("Name", data.get("name")), ("Bio", data.get("bio")),
        ("Profile", data.get("html_url")), ("Public Repos", data.get("public_repos")),
        ("Followers", data.get("followers")), ("Following", data.get("following")),
        ("Location", data.get("location")), ("Company", data.get("company")),
        ("Blog", data.get("blog")), ("Created", data.get("created_at")),
    ]
    rows = [{"label": "Username", "value": username}, {"label": "Exists", "value": "Yes"}]
    rows += [{"label": label, "value": str(value)}
             for label, value in fields if value not in (None, "")]
    return ToolResult("username-search", "Username Search (GitHub)", username, rows,
                      "Username '{}' EXISTS on GitHub.".format(username))


PLUGINS = [
    Plugin("ip-tracker", "IP Tracker", "OSINT",
           "Geolocation, ISP and map link for an IP address.",
           run_ip_tracker, ["-t/--target"], requires_authorization=True),
    Plugin("my-ip", "My IP Info", "OSINT",
           "Show local, LAN and public IP with ISP info.",
           run_my_ip, [], requires_authorization=True),
    Plugin("phone-info", "Phone Info", "OSINT",
           "Country, carrier, line type and timezone for a phone number.",
           run_phone_info, ["-t/--target"], requires_authorization=True),
    Plugin("username-search", "Username Search (GitHub)", "OSINT",
           "Check if a username exists on GitHub and show its profile.",
           run_username_search, ["-t/--target"], requires_authorization=True),
]
