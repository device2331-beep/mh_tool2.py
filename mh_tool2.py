
#!/usr/bin/env python3
"""MH TOOL - IP, number, domain and own-IP lookup utility for Termux.

Usage:
    python3 mh_tool.py

Requirements:
    Python 3 (standard library only for IP and domain lookup)
    phonenumbers (installed automatically on first use of NUMBER TRACK)
"""

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.request

# ------------------------------------------------------------------ colors
G = "\033[1;32m"   # bright green
DG = "\033[0;32m"  # dark green
W = "\033[1;37m"   # white
Y = "\033[1;33m"   # yellow
R = "\033[1;31m"   # red
N = "\033[0m"

DEVELOPER = "MH Mehidi Bro"
TIMEOUT = 10
# Used when a number is typed without a country code (e.g. 01XXXXXXXXX).
DEFAULT_REGION = "BD"

# ------------------------------------------------------------------ banner
_LETTERS = {
    "M": [" __  __ ",
          "|  \\/  |",
          "| |\\/| |",
          "| |  | |",
          "|_|  |_|"],
    "H": [" _   _ ",
          "| | | |",
          "| |_| |",
          "|  _  |",
          "|_| |_|"],
    "T": [" _____ ",
          "|_   _|",
          "  | |  ",
          "  | |  ",
          "  |_|  "],
    "O": ["  ___  ",
          " / _ \\ ",
          "| | | |",
          "| |_| |",
          " \\___/ "],
    "L": [" _      ",
          "| |     ",
          "| |     ",
          "| |___  ",
          "|_____| "],
    " ": [" ", " ", " ", " ", " "],
}


def render_banner(text="MH TOOL"):
    rows = ["", "", "", "", ""]
    for ch in text:
        glyph = _LETTERS[ch]
        for i in range(5):
            rows[i] += glyph[i]
    return rows


def term_width():
    try:
        return os.get_terminal_size().columns
    except OSError:
        return 60


def clear():
    os.system("clear" if os.name != "nt" else "cls")


def show_header():
    clear()
    width = min(term_width(), 60)
    print()
    for row in render_banner():
        print(G + row.rstrip() + N)
    print()
    print(G + "=" * width + N)
    print(W + "  Developer: " + G + DEVELOPER + N)
    print(G + "=" * width + N)
    print()


def line(label, value):
    print("  " + G + "%-13s" % label + W + ": " + N + str(value))


def title(text):
    width = min(term_width(), 60)
    print()
    print(G + "-" * width + N)
    print(G + "  " + text + N)
    print(G + "-" * width + N)


def error(msg):
    print("\r\n  " + R + "[!] " + msg + N)


def pause():
    try:
        input("\n" + DG + "  Press Enter to return to the menu..." + N)
    except EOFError:
        pass


def ask(prompt):
    value = input(G + prompt + W).strip()
    sys.stdout.write(N)
    return value


# ------------------------------------------------------------- input kinds
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_NUMBER_RE = re.compile(r"^\+?[\d\s\-()]{7,20}$")


def clean_domain(raw):
    d = raw.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0]
    d = d.rsplit("@", 1)[-1].split(":")[0].rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return d


def classify(raw):
    """Guess what a typed value is: ip, number, domain or None."""
    try:
        ipaddress.ip_address(raw)
        return "ip"
    except ValueError:
        pass
    if _NUMBER_RE.match(raw) and sum(c.isdigit() for c in raw) >= 7:
        return "number"
    if _DOMAIN_RE.match(clean_domain(raw)):
        return "domain"
    return None


# ------------------------------------------------------------------ http
def http_json(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "mh-tool/1.0", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def lookup_ip(target):
    """Return a normalized dict for an IP, or raise RuntimeError."""
    errors = []

    try:
        d = http_json("https://ipwho.is/" + target)
        if d.get("success"):
            conn = d.get("connection") or {}
            tz = d.get("timezone") or {}
            return {
                "ip": d.get("ip"),
                "type": d.get("type"),
                "continent": d.get("continent"),
                "country": d.get("country"),
                "code": d.get("country_code"),
                "region": d.get("region"),
                "city": d.get("city"),
                "postal": d.get("postal"),
                "lat": d.get("latitude"),
                "lon": d.get("longitude"),
                "timezone": tz.get("id"),
                "isp": conn.get("isp"),
                "org": conn.get("org"),
                "asn": conn.get("asn"),
            }
        errors.append(d.get("message", "lookup failed"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        errors.append(str(exc))

    try:
        fields = ("status,message,continent,country,countryCode,regionName,"
                  "city,zip,lat,lon,timezone,isp,org,as,query")
        d = http_json("http://ip-api.com/json/%s?fields=%s" % (target, fields))
        if d.get("status") == "success":
            return {
                "ip": d.get("query"),
                "type": None,
                "continent": d.get("continent"),
                "country": d.get("country"),
                "code": d.get("countryCode"),
                "region": d.get("regionName"),
                "city": d.get("city"),
                "postal": d.get("zip"),
                "lat": d.get("lat"),
                "lon": d.get("lon"),
                "timezone": d.get("timezone"),
                "isp": d.get("isp"),
                "org": d.get("org"),
                "asn": d.get("as"),
            }
        errors.append(d.get("message", "lookup failed"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        errors.append(str(exc))

    raise RuntimeError("; ".join(e for e in errors if e) or "lookup failed")


def print_ip_info(info, show_ip=True):
    if show_ip:
        line("IP", info["ip"])
    if info["type"]:
        line("Type", info["type"])
    line("Continent", info["continent"] or "-")
    line("Country", "%s (%s)" % (info["country"] or "-", info["code"] or "-"))
    line("Region", info["region"] or "-")
    line("City", info["city"] or "-")
    line("Postal", info["postal"] or "-")
    line("Latitude", info["lat"] if info["lat"] is not None else "-")
    line("Longitude", info["lon"] if info["lon"] is not None else "-")
    line("Timezone", info["timezone"] or "-")
    line("ISP", info["isp"] or "-")
    line("Org", info["org"] or "-")
    line("ASN", info["asn"] or "-")
    if info["lat"] is not None and info["lon"] is not None:
        line("Map", "https://maps.google.com/?q=%s,%s" % (info["lat"], info["lon"]))


def is_public(addr):
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


# ------------------------------------------------------------------ IP track
def ip_track(raw=None):
    title("IP TRACK")
    if raw is None:
        print(DG + "  Enter an IPv4/IPv6 address. Leave empty to look up your own." + N)
        print()
        raw = ask("  IP > ")

    target = ""
    if raw:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            error("Invalid IP address.")
            return
        if not is_public(addr):
            error("Private or reserved address, nothing to look up.")
            return
        target = str(addr)

    print("\n  " + Y + "[*] Fetching data..." + N)
    try:
        info = lookup_ip(target)
    except RuntimeError as exc:
        error("Lookup failed: %s" % exc)
        return

    title("RESULT")
    print_ip_info(info)
    print("\n  " + DG + "Note: IP location is approximate (city level)." + N)


# ------------------------------------------------------------ number track
def load_phonenumbers():
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone
        return phonenumbers, carrier, geocoder, timezone
    except ImportError:
        pass

    print("\n  " + Y + "[*] Installing required package: phonenumbers" + N)
    cmd = [sys.executable, "-m", "pip", "install", "--quiet", "phonenumbers"]
    try:
        subprocess.check_call(cmd)
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone
        return phonenumbers, carrier, geocoder, timezone
    except (subprocess.CalledProcessError, ImportError, OSError):
        error("Could not install phonenumbers.")
        print("  " + DG + "    Run manually: pip install phonenumbers" + N)
        return None


def number_track(raw=None):
    title("NUMBER TRACK")
    if raw is None:
        print(DG + "  Enter a number, e.g. +14155552671 or a local number." + N)
        print(DG + "  Local numbers use the default region: %s" % DEFAULT_REGION + N)
        print()
        raw = ask("  Number > ")
    if not raw:
        error("No number entered.")
        return

    mods = load_phonenumbers()
    if mods is None:
        return
    pn, carrier, geocoder, timezone = mods

    try:
        num = pn.parse(raw, DEFAULT_REGION)
    except pn.NumberParseException as exc:
        error("Could not parse number: %s" % exc)
        print("  " + DG + "    Use the format +<country code><number>." + N)
        return

    type_names = {
        pn.PhoneNumberType.FIXED_LINE: "Fixed line",
        pn.PhoneNumberType.MOBILE: "Mobile",
        pn.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
        pn.PhoneNumberType.TOLL_FREE: "Toll free",
        pn.PhoneNumberType.PREMIUM_RATE: "Premium rate",
        pn.PhoneNumberType.SHARED_COST: "Shared cost",
        pn.PhoneNumberType.VOIP: "VoIP",
        pn.PhoneNumberType.PERSONAL_NUMBER: "Personal number",
        pn.PhoneNumberType.PAGER: "Pager",
        pn.PhoneNumberType.UAN: "UAN",
        pn.PhoneNumberType.VOICEMAIL: "Voicemail",
        pn.PhoneNumberType.UNKNOWN: "Unknown",
    }

    fmt = pn.PhoneNumberFormat
    region = pn.region_code_for_number(num)
    zones = timezone.time_zones_for_number(num)

    title("RESULT")
    line("Valid", "Yes" if pn.is_valid_number(num) else "No")
    line("Possible", "Yes" if pn.is_possible_number(num) else "No")
    line("E.164", pn.format_number(num, fmt.E164))
    line("International", pn.format_number(num, fmt.INTERNATIONAL))
    line("National", pn.format_number(num, fmt.NATIONAL))
    line("Country code", "+%s" % num.country_code)
    line("Region", region or "-")
    line("Location", geocoder.description_for_number(num, "en") or "-")
    line("Carrier", carrier.name_for_number(num, "en") or "-")
    line("Line type", type_names.get(pn.number_type(num), "Unknown"))
    line("Timezone", ", ".join(zones) if zones else "-")
    print("\n  " + DG + "Note: data comes from offline number-range metadata." + N)
    print("  " + DG + "      Ported numbers may show the original carrier." + N)


# ---------------------------------------------------------- domain track
def rdap_lookup(domain):
    """Return registration data from RDAP, or None when unavailable."""
    try:
        d = http_json("https://rdap.org/domain/" + domain)
    except (urllib.error.URLError, OSError, ValueError):
        return None

    out = {"registrar": None, "events": {}, "ns": [], "status": []}
    for ent in d.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            vcard = (ent.get("vcardArray") or [None, []])[1]
            for item in vcard:
                if item and item[0] == "fn":
                    out["registrar"] = item[3]
            break
    for ev in d.get("events", []) or []:
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action and date:
            out["events"][action] = date[:10]
    out["ns"] = sorted(
        (n.get("ldhName") or "").lower() for n in d.get("nameservers", []) or []
        if n.get("ldhName"))
    out["status"] = d.get("status", []) or []
    return out


def domain_track(raw=None):
    title("DOMAIN TRACK")
    if raw is None:
        print(DG + "  Enter a domain name, e.g. example.com" + N)
        print()
        raw = ask("  Domain > ")
    domain = clean_domain(raw)
    if not _DOMAIN_RE.match(domain):
        error("Invalid domain name.")
        return

    print("\n  " + Y + "[*] Resolving %s ..." % domain + N)
    ips = []
    try:
        for fam, _, _, _, sockaddr in socket.getaddrinfo(domain, None):
            ip = sockaddr[0]
            if ip not in ips:
                ips.append(ip)
    except (socket.gaierror, OSError):
        pass

    print("  " + Y + "[*] Fetching registration data..." + N)
    reg = rdap_lookup(domain)

    if not ips and not reg:
        error("Domain not found or no data available.")
        return

    title("RESULT")
    line("Domain", domain)
    if ips:
        v4 = [i for i in ips if ":" not in i]
        v6 = [i for i in ips if ":" in i]
        line("IPv4", ", ".join(v4) if v4 else "-")
        line("IPv6", ", ".join(v6[:3]) if v6 else "-")
    else:
        line("IP", "does not resolve")

    if reg:
        ev = reg["events"]
        line("Registrar", reg["registrar"] or "-")
        line("Created", ev.get("registration", "-"))
        line("Updated", ev.get("last changed", "-"))
        line("Expires", ev.get("expiration", "-"))
        line("Status", ", ".join(reg["status"][:3]) if reg["status"] else "-")
        if reg["ns"]:
            line("Nameservers", reg["ns"][0])
            for ns in reg["ns"][1:6]:
                line("", ns)
        else:
            line("Nameservers", "-")
    else:
        line("Registration", "data not available")

    if ips:
        first = next((i for i in ips if is_public(ipaddress.ip_address(i))), None)
        if first:
            print("\n  " + Y + "[*] Locating %s ..." % first + N)
            try:
                info = lookup_ip(first)
                title("SERVER LOCATION")
                print_ip_info(info)
            except RuntimeError as exc:
                error("Server lookup failed: %s" % exc)
    print("\n  " + DG + "Note: the server location is where the host runs," + N)
    print("  " + DG + "      which can be a CDN and not the site owner." + N)


# ------------------------------------------------------------------ my ip
def local_ip():
    """Local network address of this device (no traffic is sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def my_ip():
    title("MY IP")
    print("\n  " + Y + "[*] Fetching data..." + N)
    local = local_ip()
    try:
        info = lookup_ip("")
    except RuntimeError as exc:
        title("RESULT")
        line("Local IP", local or "-")
        error("Public IP lookup failed: %s" % exc)
        return

    title("RESULT")
    line("Public IP", info["ip"])
    line("Local IP", local or "-")
    print_ip_info(info, show_ip=False)
    print("\n  " + DG + "Note: IP location is approximate (city level)." + N)


# -------------------------------------------------------------------- menu
def route_typed_value(raw):
    """Handle a value typed at the menu prompt instead of an option."""
    kind = classify(raw)
    if kind == "ip":
        print("\n  " + Y + "[*] Detected an IP address." + N)
        ip_track(raw)
    elif kind == "number":
        print("\n  " + Y + "[*] Detected a phone number." + N)
        number_track(raw)
    elif kind == "domain":
        print("\n  " + Y + "[*] Detected a domain name." + N)
        domain_track(raw)
    else:
        error("Invalid option. Choose 1, 2, 3, 4 or 0.")


def menu():
    while True:
        show_header()
        print("  " + G + "[1]" + W + " IP TRACK" + N)
        print("  " + G + "[2]" + W + " NUMBER TRACK" + N)
        print("  " + G + "[3]" + W + " DOMAIN TRACK" + N)
        print("  " + G + "[4]" + W + " MY IP" + N)
        print("  " + G + "[0]" + W + " EXIT" + N)
        print()
        try:
            choice = ask("  Select > ")
            if choice == "1":
                ip_track()
            elif choice == "2":
                number_track()
            elif choice == "3":
                domain_track()
            elif choice == "4":
                my_ip()
            elif choice.lower() in ("0", "q", "exit"):
                break
            elif choice:
                route_typed_value(choice)
            else:
                continue
            pause()
        except EOFError:
            break

    print("\n  " + G + "Goodbye." + N + "\n")


def main():
    try:
        menu()
    except KeyboardInterrupt:
        print("\n\n  " + G + "Goodbye." + N + "\n")
    finally:
        sys.stdout.write(N)


if __name__ == "__main__":
    main()
