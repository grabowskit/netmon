"""Read-only local network device scanner and household inventory sync (Phase 2).

Combines Deco client snapshots with cheap, read-only LAN probes:
- Private-address (randomized MAC) detection
- IEEE OUI manufacturer lookup
- Bonjour / mDNS service discovery (macOS dns-sd when available)
- SSDP / UPnP M-SEARCH + local XML description fetch
- NetBIOS / SMB NBSTAT name query (UDP 137)
- Roku ECP /query/device-info (HTTP 8060)
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import struct
import subprocess
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any

from .db import connect, get_db_path, get_netmon_dir, init_db
from .oui import is_private_mac, lookup_maker, normalize_mac

SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_REQUEST = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 1\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode("ascii")


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private and not addr.is_loopback
    except ValueError:
        return False


def format_uptime(seconds: int | None) -> str:
    if seconds is None or seconds < 0:
        return ""
    days, rem = divmod(int(seconds), 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def _fetch_ssdp_xml(location: str, timeout_s: float = 0.8) -> dict[str, str]:
    """Fetch a local LAN SSDP device description XML and extract maker/model/friendlyName."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(location)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or not _is_private_ip(parsed.hostname):
            return {}
        req = urllib.request.Request(location, headers={"User-Agent": "netmon-scanner/1.0"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = resp.read(65536)
        root = ET.fromstring(body)
        info: dict[str, str] = {}
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag in ("friendlyName", "manufacturer", "modelName", "modelDescription") and elem.text:
                info.setdefault(tag, elem.text.strip())
        return info
    except Exception:
        return {}


def probe_ssdp(timeout_s: float = 1.2) -> dict[str, dict[str, Any]]:
    """Send a single SSDP M-SEARCH on the local LAN and map responding IPs to metadata."""
    results: dict[str, dict[str, Any]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(timeout_s)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(SSDP_REQUEST, SSDP_ADDR)
        locations: dict[str, str] = {}
        while True:
            try:
                data, (ip, _port) = sock.recvfrom(4096)
            except socket.timeout:
                break
            if not _is_private_ip(ip):
                continue
            text = data.decode("utf-8", errors="replace")
            headers: dict[str, str] = {}
            for line in text.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            entry = results.setdefault(ip, {"server": "", "st": "", "location": ""})
            if headers.get("server") and not entry["server"]:
                entry["server"] = headers["server"]
            if headers.get("st") and not entry["st"]:
                entry["st"] = headers["st"]
            if headers.get("location") and ip not in locations:
                locations[ip] = headers["location"]
                entry["location"] = headers["location"]
        for ip, loc in locations.items():
            xml_info = _fetch_ssdp_xml(loc)
            if xml_info:
                results[ip].update(xml_info)
    except Exception:
        return results
    finally:
        sock.close()
    return results


def probe_netbios(ip: str, timeout_s: float = 0.4) -> dict[str, str] | None:
    """Query UDP 137 NBSTAT for a Windows/NAS NetBIOS computer name."""
    if not _is_private_ip(ip):
        return None
    # Standard NetBIOS Node Status Request for wildcard "*"
    query = (
        b"\xa2\x48\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout_s)
        sock.sendto(query, (ip, 137))
        data, _ = sock.recvfrom(1024)
        if len(data) < 57:
            return None
        num_names = data[56]
        computer = ""
        workgroup = ""
        offset = 57
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            raw_name = data[offset : offset + 15].decode("ascii", errors="ignore").strip()
            suffix = data[offset + 15]
            flags = struct.unpack("!H", data[offset + 16 : offset + 18])[0]
            is_group = bool(flags & 0x8000)
            if suffix == 0x00 and not is_group and not computer and raw_name:
                computer = raw_name
            elif suffix == 0x00 and is_group and not workgroup and raw_name:
                workgroup = raw_name
            offset += 18
        if computer or workgroup:
            return {"name": computer, "workgroup": workgroup}
    except Exception:
        return None
    finally:
        sock.close()
    return None


def probe_roku_ecp(ip: str, timeout_s: float = 0.5) -> dict[str, Any] | None:
    """Read-only Roku External Control Protocol device-info lookup (port 8060)."""
    if not _is_private_ip(ip):
        return None
    url = f"http://{ip}:8060/query/device-info"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "netmon-scanner/1.0"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                return None
            body = resp.read(32768)
        root = ET.fromstring(body)
        if root.tag != "device-info":
            return None
        fields: dict[str, Any] = {}
        for tag in ("user-device-name", "model-name", "friendly-model-name", "software-version", "uptime"):
            el = root.find(tag)
            if el is not None and el.text:
                fields[tag] = el.text.strip()
        if "uptime" in fields:
            try:
                fields["uptime_s"] = int(fields["uptime"])
                fields["uptime_text"] = format_uptime(fields["uptime_s"])
            except ValueError:
                pass
        return fields or None
    except Exception:
        return None


def probe_bonjour(timeout_s: float = 1.2) -> dict[str, dict[str, Any]]:
    """Browse common Bonjour services on macOS using dns-sd (best-effort, non-blocking)."""
    if not shutil.which("dns-sd"):
        return {}
    services = ["_airplay._tcp", "_companion-link._tcp", "_ipp._tcp", "_googlecast._tcp", "_smb._tcp"]
    discovered: dict[str, dict[str, Any]] = {}
    for svc in services:
        try:
            proc = subprocess.Popen(
                ["dns-sd", "-B", svc, "local."],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            try:
                out, _ = proc.communicate(timeout=timeout_s / len(services) + 0.35)
            except subprocess.TimeoutExpired:
                proc.terminate()
                out, _ = proc.communicate(timeout=0.5)
            for line in out.splitlines():
                if " Add " not in line:
                    continue
                parts = line.split(svc, 1)
                if len(parts) == 2:
                    inst = parts[1].strip()
                    if inst:
                        key = _norm_name(inst)
                        entry = discovered.setdefault(key, {"name": inst, "services": []})
                        if svc not in entry["services"]:
                            entry["services"].append(svc)
        except Exception:
            continue
    return discovered


def _norm_name(name: str | None) -> str:
    if not name:
        return ""
    return re.sub(r"[^a-z0-9]+", "", name.lower())


def infer_identity(
    deco_name: str,
    maker: str,
    is_private: bool,
    bonjour: dict[str, Any] | None = None,
    ssdp: dict[str, Any] | None = None,
    netbios: dict[str, Any] | None = None,
    roku: dict[str, Any] | None = None,
) -> tuple[str, str, str, str]:
    """Combine probe evidence into (device_type, os_guess, uptime_text, confidence_note)."""
    name_low = (deco_name or "").lower()
    b_name = (bonjour or {}).get("name", "")
    b_low = b_name.lower()
    s_text = " ".join(
        str((ssdp or {}).get(k, ""))
        for k in ("friendlyName", "manufacturer", "modelName", "modelDescription", "server")
    ).lower()

    uptime_text = (roku or {}).get("uptime_text", "")

    if roku:
        model = roku.get("friendly-model-name") or roku.get("model-name") or "Roku"
        ver = roku.get("software-version", "")
        os_g = f"Roku OS {ver}".strip()
        return ("tv", os_g, uptime_text, f"{model}, {os_g} (from Roku ECP API)")

    if "fire tv" in s_text or "firetv" in name_low or ("tcl" in maker.lower() and "fire" in s_text):
        label = f"{maker} TV" if maker and maker != "Private MAC" else "Fire TV"
        return ("tv", "Fire TV OS", uptime_text, f"{label}, Fire TV OS (from maker and SSDP)")

    if "iphone" in name_low or "iphone" in b_low:
        src = "Bonjour and Private MAC" if (bonjour and is_private) else ("Bonjour" if bonjour else "hostname")
        return ("phone", "iOS", uptime_text, f"Apple iPhone (from {src})")

    if "ipad" in name_low or "ipad" in b_low:
        src = "Bonjour and Private MAC" if (bonjour and is_private) else ("Bonjour" if bonjour else "hostname")
        return ("tablet", "iPadOS", uptime_text, f"Apple iPad (from {src})")

    if any(k in name_low or k in b_low for k in ("macbook", "imac", "mac-mini", "macmini", "mac studio")):
        return ("laptop", "macOS", uptime_text, "Apple Mac (from hostname/Bonjour)")

    if "appletv" in name_low or "apple-tv" in name_low or "apple tv" in b_low:
        return ("tv", "tvOS", uptime_text, "Apple TV (from hostname/Bonjour)")

    if "synology" in maker.lower() or "diskstation" in name_low or (netbios and "diskstation" in netbios.get("name", "").lower()):
        return ("nas", "Synology DSM", uptime_text, "Synology NAS (from maker and NetBIOS)")

    if any(k in maker.lower() for k in ("brother", "hp", "canon", "epson")) or (bonjour and "_ipp._tcp" in bonjour.get("services", [])):
        return ("printer", "Printer firmware", uptime_text, f"{maker or 'Network'} printer (from maker/Bonjour)")

    if any(k in maker.lower() for k in ("tcl", "lg", "samsung", "roku", "sony")) and ("tv" in name_low or "tv" in s_text or maker.lower() in ("tcl", "roku")):
        return ("tv", f"{maker} Smart TV", uptime_text, f"{maker} TV (from MAC maker/SSDP)")

    if any(k in maker.lower() for k in ("espressif", "wyze", "philips hue", "lutron", "ecobee", "sonos")):
        return ("iot", f"{maker} IoT", uptime_text, f"{maker} smart device (from MAC maker)")

    if "tp-link" in maker.lower() or "deco" in name_low:
        return ("network", "TP-Link Deco", uptime_text, "TP-Link networking gear (from MAC maker)")

    if netbios and netbios.get("name"):
        return ("laptop", "Windows / SMB", uptime_text, f"Windows/SMB host {netbios['name']} (from NetBIOS)")

    if maker == "Apple":
        return ("phone", "Apple OS", uptime_text, "Apple device (from MAC maker)")

    if is_private:
        return ("phone", "Mobile / Private MAC", uptime_text, "Randomized private MAC (phone, tablet, or Mac)")

    if maker:
        return ("other", "", uptime_text, f"{maker} device (from MAC maker)")

    return ("other", "", uptime_text, "Identified from Deco client list only")


def _compute_online_since(conn, mac: str, latest_ts: str) -> str:
    """Return earliest timestamp of the current contiguous Deco appearance for a MAC."""
    rows = conn.execute(
        "SELECT DISTINCT ts FROM deco_clients ORDER BY ts DESC LIMIT 96"
    ).fetchall()
    all_ts = [r["ts"] for r in rows]
    present = {
        r["ts"]
        for r in conn.execute(
            "SELECT ts FROM deco_clients WHERE UPPER(REPLACE(mac, '-', ':')) = ?",
            (mac,),
        ).fetchall()
    }
    since = latest_ts
    for ts in all_ts:
        if ts in present:
            since = ts
        else:
            break
    return since


def _find_private_mac_match(conn, device_id: int, hostname: str, bonjour_name: str) -> int | None:
    """Look for a trusted inventory entry with the same hostname or Bonjour name."""
    candidates = [n for n in (_norm_name(hostname), _norm_name(bonjour_name)) if len(n) >= 4]
    if not candidates:
        return None
    rows = conn.execute(
        "SELECT id, nickname, hostname, bonjour_name FROM devices WHERE id != ? AND status = 'trusted'",
        (device_id,),
    ).fetchall()
    for r in rows:
        existing = {_norm_name(r["hostname"]), _norm_name(r["bonjour_name"]), _norm_name(r["nickname"])}
        if any(c in existing for c in candidates):
            return int(r["id"])
    return None


def sync_inventory(
    db_path: Path | None = None,
    netmon_dir: Path | None = None,
    run_active_probes: bool = False,
    ssdp_fn=probe_ssdp,
    bonjour_fn=probe_bonjour,
    netbios_fn=probe_netbios,
    roku_fn=probe_roku_ecp,
) -> dict[str, int]:
    """Merge Deco client snapshots and optional LAN probes into the SQLite devices inventory."""
    db = db_path or get_db_path()
    init_db(db)
    _ = netmon_dir or get_netmon_dir()

    stats = {"seen": 0, "created": 0, "updated": 0, "private_matches": 0}
    with connect(db) as conn:
        latest_row = conn.execute("SELECT MAX(ts) AS ts FROM deco_clients").fetchone()
        latest_ts = latest_row["ts"] if latest_row else None
        if not latest_ts:
            return stats

        client_rows = conn.execute(
            "SELECT ts, node, name, mac, ip, band FROM deco_clients WHERE ts = ?",
            (latest_ts,),
        ).fetchall()
        stats["seen"] = len(client_rows)

        ssdp_map: dict[str, dict[str, Any]] = ssdp_fn() if run_active_probes else {}
        bonjour_map: dict[str, dict[str, Any]] = bonjour_fn() if run_active_probes else {}

        for row in client_rows:
            mac = normalize_mac(row["mac"])
            if not mac:
                continue
            deco_name = (row["name"] or "").strip()
            ip = (row["ip"] or "").strip()
            node = (row["node"] or "").strip()
            band = (row["band"] or "").strip()

            priv = is_private_mac(mac)
            maker = lookup_maker(mac)

            bonjour_hit = bonjour_map.get(_norm_name(deco_name)) if deco_name else None
            ssdp_hit = ssdp_map.get(ip) if ip else None
            netbios_hit = netbios_fn(ip) if (run_active_probes and ip) else None
            should_try_roku = run_active_probes and ip and (
                maker == "Roku"
                or "roku" in deco_name.lower()
                or (ssdp_hit and "roku" in str(ssdp_hit.get("server", "")).lower())
            )
            roku_hit = roku_fn(ip) if should_try_roku else None

            dev_type, os_guess, uptime_text, confidence_note = infer_identity(
                deco_name, maker, priv, bonjour_hit, ssdp_hit, netbios_hit, roku_hit
            )
            bonjour_name = (bonjour_hit or {}).get("name", "")
            online_since = _compute_online_since(conn, mac, latest_ts)

            probes: dict[str, Any] = {
                "deco": {"name": deco_name, "node": node, "band": band, "ip": ip, "ts": latest_ts},
                "mac_check": {"mac": mac, "is_private_mac": priv, "maker": maker or "Unknown"},
            }
            if bonjour_hit:
                probes["bonjour"] = bonjour_hit
            if ssdp_hit:
                probes["ssdp"] = ssdp_hit
            if netbios_hit:
                probes["netbios"] = netbios_hit
            if roku_hit:
                probes["roku_ecp"] = roku_hit

            # Look up by device_macs alias first, then primary_mac
            alias = conn.execute("SELECT device_id FROM device_macs WHERE mac = ?", (mac,)).fetchone()
            existing = None
            if alias:
                existing = conn.execute("SELECT * FROM devices WHERE id = ?", (alias["device_id"],)).fetchone()
            if not existing:
                existing = conn.execute("SELECT * FROM devices WHERE primary_mac = ?", (mac,)).fetchone()

            if existing:
                # Preserve user-chosen nickname, owner, status, and device_type once labeled
                existing_probes = {}
                try:
                    existing_probes = json.loads(existing["probes_json"] or "{}")
                except Exception:
                    existing_probes = {}
                existing_probes.update(probes)

                new_nickname = existing["nickname"]
                if existing["status"] == "unknown" and deco_name and new_nickname.startswith("Unknown "):
                    new_nickname = deco_name

                new_type = existing["device_type"]
                if new_type == "other" and dev_type != "other":
                    new_type = dev_type

                suggested = existing["suggested_merge_device_id"]
                if existing["status"] == "unknown" and priv:
                    suggested = _find_private_mac_match(conn, existing["id"], deco_name, bonjour_name)
                    if suggested:
                        stats["private_matches"] += 1

                conn.execute(
                    """
                    UPDATE devices SET
                        nickname = ?,
                        device_type = ?,
                        is_private_mac = ?,
                        maker = CASE WHEN ? != '' THEN ? ELSE maker END,
                        hostname = CASE WHEN ? != '' THEN ? ELSE hostname END,
                        bonjour_name = CASE WHEN ? != '' THEN ? ELSE bonjour_name END,
                        os_guess = CASE WHEN ? != '' THEN ? ELSE os_guess END,
                        uptime_text = CASE WHEN ? != '' THEN ? ELSE uptime_text END,
                        confidence_note = ?,
                        last_node = ?,
                        last_band = ?,
                        last_ip = ?,
                        online_since = ?,
                        last_seen = ?,
                        suggested_merge_device_id = ?,
                        probes_json = ?
                    WHERE id = ?
                    """,
                    (
                        new_nickname, new_type, int(priv),
                        maker, maker,
                        deco_name, deco_name,
                        bonjour_name, bonjour_name,
                        os_guess, os_guess,
                        uptime_text, uptime_text,
                        confidence_note,
                        node, band, ip, online_since, latest_ts,
                        suggested, json.dumps(existing_probes, sort_keys=True),
                        existing["id"],
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO device_macs (mac, device_id, is_private_mac, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(mac) DO UPDATE SET last_seen = excluded.last_seen
                    """,
                    (mac, existing["id"], int(priv), latest_ts, latest_ts),
                )
                stats["updated"] += 1
            else:
                display_name = (
                    (roku_hit or {}).get("user-device-name")
                    or (ssdp_hit or {}).get("friendlyName")
                    or bonjour_name
                    or deco_name
                    or (f"Unknown {maker}" if maker and maker != "Private MAC" else f"Unknown {mac[-5:]}")
                )
                cur = conn.execute(
                    """
                    INSERT INTO devices (
                        primary_mac, nickname, owner, device_type, status, is_private_mac,
                        maker, hostname, bonjour_name, os_guess, uptime_text, confidence_note,
                        last_node, last_band, last_ip, first_seen, online_since, last_seen,
                        probes_json
                    ) VALUES (?, ?, 'Unknown', ?, 'unknown', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mac, display_name, dev_type, int(priv),
                        maker, deco_name, bonjour_name, os_guess, uptime_text, confidence_note,
                        node, band, ip, latest_ts, online_since, latest_ts,
                        json.dumps(probes, sort_keys=True),
                    ),
                )
                dev_id = cur.lastrowid
                conn.execute(
                    "INSERT OR REPLACE INTO device_macs (mac, device_id, is_private_mac, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)",
                    (mac, dev_id, int(priv), latest_ts, latest_ts),
                )
                if priv:
                    suggested = _find_private_mac_match(conn, dev_id, deco_name, bonjour_name)
                    if suggested:
                        conn.execute("UPDATE devices SET suggested_merge_device_id = ? WHERE id = ?", (suggested, dev_id))
                        stats["private_matches"] += 1
                stats["created"] += 1

    return stats


if __name__ == "__main__":
    print(json.dumps(sync_inventory(run_active_probes=True), indent=2))
