"""MAC address normalization, private-address detection, and full IEEE OUI lookup."""

from __future__ import annotations

import csv
import gzip
import re
from functools import lru_cache
from pathlib import Path

MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$")
DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_OUI_CSV = DATA_DIR / "oui.csv"
BUNDLED_OUI_GZ = DATA_DIR / "oui.tsv.gz"

# Compact fallback table if data/oui.tsv.gz is absent or overridden for newer prefixes.
BUILTIN_OUIS: dict[str, str] = {
    "001CB3": "Apple", "002500": "Apple", "040CCE": "Apple", "147DD2": "Apple",
    "28CFE9": "Apple", "3C0630": "Apple", "5C969D": "Apple", "705681": "Apple",
    "8C8590": "Apple", "A483E7": "Apple", "ACBC32": "Apple", "D0034B": "Apple",
    "F01898": "Apple", "F45C89": "Apple",
    "000D4B": "Roku", "080581": "Roku", "105932": "Roku", "20EFBD": "Roku",
    "84EAED": "Roku", "AC3A7A": "Roku", "B0A737": "Roku", "B83E59": "Roku",
    "C83A6B": "Roku", "CC6DA0": "Roku", "D4E22F": "Roku", "D83134": "Roku",
    "DC3A5E": "Roku",
    "287610": "TCL", "4C1744": "TCL", "688F84": "TCL", "7C67A2": "TCL",
    "A43BFA": "TCL", "D452EE": "TCL",
    "18FE34": "Espressif", "240AC4": "Espressif", "2462AB": "Espressif",
    "246F28": "Espressif", "30AEA4": "Espressif", "3C71BF": "Espressif",
    "483FDA": "Espressif", "5CCF7F": "Espressif", "600194": "Espressif",
    "84CCA8": "Espressif", "84F3EB": "Espressif", "A4CF12": "Espressif",
    "BCFF4D": "Espressif", "C8C9A3": "Espressif", "CC50E3": "Espressif",
    "DC4F22": "Espressif", "ECFAB4": "Espressif",
    "001132": "Synology", "9009D0": "Synology",
    "000E58": "Sonos", "347E5C": "Sonos", "48A6B8": "Sonos", "5CAAFD": "Sonos",
    "7828CA": "Sonos", "949F3E": "Sonos", "B8E937": "Sonos",
    "001788": "Philips Hue", "ECB5FA": "Philips Hue",
    "000F55": "Lutron", "047863": "Lutron",
    "446132": "Ecobee",
    "2CAA8E": "Wyze", "7C78B2": "Wyze", "D03F27": "Wyze",
    "28CDC1": "Raspberry Pi", "B827EB": "Raspberry Pi", "D83ADD": "Raspberry Pi",
    "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
}

# Vendor keyword -> friendly hardware category/description hint
VENDOR_HINTS: list[tuple[str, str, str]] = [
    ("espressif", "iot", "ESP32/ESP8266 IoT device (smart plug, bulb, or sensor)"),
    ("tuya", "iot", "Tuya Wi-Fi smart home device"),
    ("shenzhen bilian", "iot", "Wi-Fi IoT module (smart home / appliance)"),
    ("shelly", "iot", "Shelly smart relay or sensor"),
    ("wyze", "iot", "Wyze camera or smart home device"),
    ("ecobee", "iot", "Ecobee smart thermostat"),
    ("lutron", "iot", "Lutron smart lighting bridge/switch"),
    ("philips", "iot", "Philips Hue lighting bridge or device"),
    ("signify", "iot", "Signify / Philips Hue smart lighting"),
    ("ring", "iot", "Ring doorbell or security camera"),
    ("chamberlain", "iot", "Chamberlain / myQ garage opener"),
    ("irobot", "iot", "iRobot Roomba vacuum"),
    ("roborock", "iot", "Roborock robot vacuum"),
    ("roku", "tv", "Roku streaming player or Roku TV"),
    ("tcl", "tv", "TCL smart TV"),
    ("vizio", "tv", "Vizio smart TV or soundbar"),
    ("sonos", "iot", "Sonos wireless speaker or soundbar"),
    ("synology", "nas", "Synology NAS server"),
    ("qnap", "nas", "QNAP NAS server"),
    ("western digital", "nas", "Western Digital storage / NAS"),
    ("apple", "phone", "Apple device (iPhone, iPad, Mac, or Apple TV)"),
    ("amazon", "tv", "Amazon Fire TV, Echo, Kindle, or Ring"),
    ("google", "iot", "Google Nest, Chromecast, or Pixel"),
    ("nest labs", "iot", "Google Nest thermostat, camera, or protect"),
    ("brother", "printer", "Brother network printer or scanner"),
    ("hewlett packard", "printer", "HP printer or PC"),
    ("hp inc", "printer", "HP printer or PC"),
    ("canon", "printer", "Canon printer or camera"),
    ("epson", "printer", "Epson printer"),
    ("tp-link", "network", "TP-Link Deco mesh node, switch, or Kasa/Tapo plug"),
    ("ubiquiti", "network", "Ubiquiti UniFi networking gear"),
    ("netgear", "network", "Netgear router, switch, or AP"),
    ("asus", "network", "ASUS router or computer"),
    ("raspberry pi", "iot", "Raspberry Pi single-board computer"),
    ("intel", "laptop", "Intel Wi-Fi/Ethernet adapter (PC, laptop, or mini PC)"),
    ("realtek", "other", "Realtek network adapter (PC, TV, or USB dongle)"),
    ("dell", "laptop", "Dell computer or dock"),
    ("lenovo", "laptop", "Lenovo computer"),
    ("microsoft", "laptop", "Microsoft Surface, Xbox, or Windows PC"),
    ("nintendo", "tv", "Nintendo Switch or console"),
    ("sony", "tv", "Sony PlayStation, TV, or audio device"),
    ("samsung", "tv", "Samsung phone, TV, or appliance"),
    ("lg electronics", "tv", "LG smart TV or appliance"),
    ("lg innotek", "iot", "LG Wi-Fi module (TV or appliance)"),
]


def normalize_mac(mac: str | None) -> str:
    """Return canonical uppercase colon-separated MAC (AA:BB:CC:DD:EE:FF), or empty string."""
    if not mac:
        return ""
    cleaned = mac.strip().upper().replace("-", ":")
    if not MAC_RE.match(cleaned):
        return cleaned
    return cleaned


def is_private_mac(mac: str | None) -> bool:
    """Return True if the MAC has the IEEE locally-administered bit set (randomized/private)."""
    norm = normalize_mac(mac)
    if not MAC_RE.match(norm):
        return False
    first_octet = int(norm.split(":")[0], 16)
    return bool(first_octet & 0x02) and not bool(first_octet & 0x01)


@lru_cache(maxsize=4)
def _load_oui_csv(path_str: str) -> dict[str, str]:
    path = Path(path_str)
    table: dict[str, str] = {}
    if not path.is_file():
        return table
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for row in csv.reader(f):
                if len(row) >= 3:
                    prefix = row[1].strip().upper().replace(":", "").replace("-", "")
                    org = row[2].strip()
                    if len(prefix) == 6 and org and prefix != "ASSIGNMENT":
                        table[prefix] = org
    except Exception:
        return {}
    return table


@lru_cache(maxsize=2)
def _load_bundled_oui(path_str: str) -> dict[str, str]:
    path = Path(path_str)
    table: dict[str, str] = {}
    if not path.is_file():
        return table
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as gz:
            for line in gz:
                parts = line.rstrip("\n").split("\t", 1)
                if len(parts) == 2 and len(parts[0]) == 6:
                    table[parts[0]] = parts[1]
    except Exception:
        return {}
    return table


def _clean_vendor_name(org: str) -> str:
    """Trim noisy corporate boilerplate while keeping the recognizable brand."""
    s = org.strip()
    if s == "IEEE Registration Authority":
        return ""
    s = re.sub(r",?\s*\b(Inc\.?|Corp\.?|Corporation|Co\.?,?\s*Ltd\.?|Ltd\.?|LLC|GmbH|S\.A\.|PLC)\b\.?$", "", s, flags=re.IGNORECASE).strip(" ,")
    return s or org.strip()


def lookup_maker(mac: str | None, oui_file: Path | None = None) -> str:
    """Return manufacturer name from local IEEE OUI CSV, bundled 32k IEEE DB, or built-in table."""
    norm = normalize_mac(mac)
    if not MAC_RE.match(norm):
        return ""
    if is_private_mac(norm):
        return "Private MAC"
    prefix = norm.replace(":", "")[:6]

    file_path = oui_file or DEFAULT_OUI_CSV
    if file_path.is_file():
        org = _load_oui_csv(str(file_path.resolve())).get(prefix, "")
        cleaned = _clean_vendor_name(org)
        if cleaned:
            return cleaned

    if prefix in BUILTIN_OUIS:
        return BUILTIN_OUIS[prefix]

    if BUNDLED_OUI_GZ.is_file():
        org = _load_bundled_oui(str(BUNDLED_OUI_GZ.resolve())).get(prefix, "")
        cleaned = _clean_vendor_name(org)
        if cleaned:
            return cleaned

    return ""


def vendor_hint(maker: str) -> tuple[str, str]:
    """Return (guessed_device_type, hardware_description) from a MAC vendor string."""
    low = (maker or "").lower()
    if not low or low == "private mac":
        return ("", "")
    for key, dev_type, desc in VENDOR_HINTS:
        if key in low:
            return (dev_type, desc)
    return ("other", f"{maker} network device")


IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"


def refresh_oui_csv(
    dest: Path | None = None,
    url: str = IEEE_OUI_URL,
    timeout_s: float = 25.0,
    min_entries: int = 1000,
) -> dict[str, object]:
    """Download the latest official IEEE OUI CSV atomically and clear the OUI cache."""
    import urllib.request

    target = dest or DEFAULT_OUI_CSV
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".csv.tmp")

    req = urllib.request.Request(url, headers={"User-Agent": "netmon/1.0"})
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        data = resp.read()

    tmp.write_bytes(data)
    parsed = _load_oui_csv(str(tmp.resolve()))
    _load_oui_csv.cache_clear()
    if len(parsed) < min_entries:
        tmp.unlink(missing_ok=True)
        raise ValueError(f"Downloaded OUI CSV had too few entries ({len(parsed)})")

    tmp.replace(target)
    _load_oui_csv.cache_clear()
    return {"path": str(target), "entries": len(parsed)}


def get_oui_status(oui_file: Path | None = None) -> dict[str, object]:
    """Return which OUI database is currently active and its entry count."""
    from datetime import datetime

    file_path = oui_file or DEFAULT_OUI_CSV
    if file_path.is_file():
        count = len(_load_oui_csv(str(file_path.resolve())))
        mtime = datetime.fromtimestamp(file_path.stat().st_mtime).strftime("%Y-%m-%d")
        return {"source": "IEEE oui.csv", "entries": count, "updated": mtime}
    if BUNDLED_OUI_GZ.is_file():
        count = len(_load_bundled_oui(str(BUNDLED_OUI_GZ.resolve())))
        return {"source": "bundled OUI DB", "entries": count, "updated": "2022 snapshot"}
    return {"source": "built-in fallback", "entries": len(BUILTIN_OUIS), "updated": ""}


if __name__ == "__main__":
    import json
    import sys

    if "--update" in sys.argv:
        print(json.dumps(refresh_oui_csv(), indent=2))
    else:
        print(json.dumps(get_oui_status(), indent=2))

