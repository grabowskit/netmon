"""MAC address normalization, private-address detection, and OUI maker lookup."""

from __future__ import annotations

import csv
import re
from functools import lru_cache
from pathlib import Path

MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$")
DEFAULT_OUI_CSV = Path(__file__).resolve().parent / "data" / "oui.csv"

# Built-in fallback table for common household device OUIs (first 3 bytes, uppercase hex without separators).
# A full IEEE oui.csv placed at web/data/oui.csv automatically overrides and extends this table.
BUILTIN_OUIS: dict[str, str] = {
    # Apple
    "001CB3": "Apple", "002500": "Apple", "040CCE": "Apple", "147DD2": "Apple",
    "28CFE9": "Apple", "3C0630": "Apple", "5C969D": "Apple", "705681": "Apple",
    "8C8590": "Apple", "A483E7": "Apple", "ACBC32": "Apple", "D0034B": "Apple",
    "F01898": "Apple", "F45C89": "Apple",
    # Roku
    "000D4B": "Roku", "080581": "Roku", "105932": "Roku", "20EFBD": "Roku",
    "84EAED": "Roku", "AC3A7A": "Roku", "B0A737": "Roku", "B83E59": "Roku",
    "C83A6B": "Roku", "CC6DA0": "Roku", "D4E22F": "Roku", "D83134": "Roku",
    "DC3A5E": "Roku",
    # TCL
    "287610": "TCL", "4C1744": "TCL", "688F84": "TCL", "7C67A2": "TCL",
    "A43BFA": "TCL", "D452EE": "TCL",
    # Amazon (Fire TV, Echo, Kindle, Ring)
    "00FC8B": "Amazon", "0C47C9": "Amazon", "18742E": "Amazon", "34D270": "Amazon",
    "40B4CD": "Amazon", "44650D": "Amazon", "50DCE7": "Amazon", "6854FD": "Amazon",
    "74C246": "Amazon", "84D6D0": "Amazon", "A002DC": "Amazon", "F0F0A4": "Amazon",
    # Espressif (smart plugs, bulbs, ESP32/ESP8266 IoT)
    "18FE34": "Espressif", "240AC4": "Espressif", "2462AB": "Espressif",
    "246F28": "Espressif", "30AEA4": "Espressif", "3C71BF": "Espressif",
    "483FDA": "Espressif", "5CCF7F": "Espressif", "600194": "Espressif",
    "84CCA8": "Espressif", "84F3EB": "Espressif", "A4CF12": "Espressif",
    "BCFF4D": "Espressif", "C8C9A3": "Espressif", "CC50E3": "Espressif",
    "DC4F22": "Espressif", "ECFAB4": "Espressif",
    # Synology
    "001132": "Synology", "9009D0": "Synology",
    # Google / Nest / Chromecast
    "18D6C7": "TP-Link", "1C3BF3": "TP-Link", "50C7BF": "TP-Link", "B0BE76": "TP-Link",
    "D807B6": "TP-Link", "E4C32A": "TP-Link", "F4F26D": "TP-Link",
    "18B430": "Google Nest", "3C5AB4": "Google", "546009": "Google",
    "6C2995": "Google", "94EB2C": "Google", "D86C63": "Google", "F4F5D8": "Google",
    # Sonos
    "000E58": "Sonos", "347E5C": "Sonos", "48A6B8": "Sonos", "5CAAFD": "Sonos",
    "7828CA": "Sonos", "949F3E": "Sonos", "B8E937": "Sonos",
    # Printers & Home Gear
    "001B10": "Brother", "008077": "Brother", "30055C": "Brother", "B42200": "Brother",
    "001788": "Philips Hue", "ECB5FA": "Philips Hue",
    "000F55": "Lutron", "047863": "Lutron",
    "446132": "Ecobee",
    "2CAA8E": "Wyze", "7C78B2": "Wyze", "D03F27": "Wyze",
    # Raspberry Pi
    "28CDC1": "Raspberry Pi", "B827EB": "Raspberry Pi", "D83ADD": "Raspberry Pi",
    "DC A632": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
    # Samsung / LG / Sony / Nintendo / Microsoft
    "001632": "Samsung", "5C0A5B": "Samsung", "9401C2": "Samsung", "CC07AB": "Samsung",
    "001E75": "LG", "3C4D30": "LG", "785DC8": "LG",
    "001A80": "Sony", "709E29": "Sony", "FC0FE6": "Sony",
    "00191D": "Nintendo", "7CBB8A": "Nintendo", "98B6E9": "Nintendo",
    "0050F2": "Microsoft", "281878": "Microsoft", "7C1E52": "Microsoft",
}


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
    # Bit 1 (0x02) = locally administered; bit 0 (0x01) = unicast (0) vs multicast (1)
    return bool(first_octet & 0x02) and not bool(first_octet & 0x01)


@lru_cache(maxsize=4)
def _load_oui_file(path_str: str) -> dict[str, str]:
    path = Path(path_str)
    table: dict[str, str] = {}
    if not path.is_file():
        return table
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            for row in reader:
                if len(row) >= 3:
                    prefix = row[1].strip().upper().replace(":", "").replace("-", "")
                    org = row[2].strip()
                    if len(prefix) == 6 and org and prefix != "ASSIGNMENT":
                        table[prefix] = org
    except Exception:
        return {}
    return table


def lookup_maker(mac: str | None, oui_file: Path | None = None) -> str:
    """Return manufacturer name from local IEEE OUI CSV or built-in table."""
    norm = normalize_mac(mac)
    if not MAC_RE.match(norm):
        return ""
    if is_private_mac(norm):
        return "Private MAC"
    prefix = norm.replace(":", "")[:6]
    file_path = oui_file or DEFAULT_OUI_CSV
    if file_path.is_file():
        file_table = _load_oui_file(str(file_path.resolve()))
        if prefix in file_table:
            return file_table[prefix]
    return BUILTIN_OUIS.get(prefix, "")
