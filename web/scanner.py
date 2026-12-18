"""Read-only local network device scanner and inventory sync.

Combines Deco client snapshots with cheap, read-only LAN protocols:
- Private-address (randomized MAC) detection
- Full IEEE OUI manufacturer lookup + hardware category hints
- Reverse DNS / local mDNS PTR (`socket.gethostbyaddr`)
- Bonjour / mDNS browse + service TXT record resolution (`dns-sd` on macOS)
- SSDP / UPnP M-SEARCH + local XML description (`friendlyName`, `manufacturer`, `modelName`, `modelNumber`)
- NetBIOS / SMB NBSTAT name query (UDP 137)
- Roku ECP (`:8060/query/device-info`), Google Cast (`:8008/setup/eureka_info`),
  Sonos (`:1400/xml/device_description.xml`), and HTTP `<title>` / `Server` banner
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
from pathlib import Path
from typing import Any

from .db import connect, get_db_path, get_netmon_dir, init_db
from .oui import is_private_mac, lookup_maker, normalize_mac, vendor_hint

SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_REQUEST = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 1\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode("ascii")

GENERIC_NAME_RE = re.compile(r"^(?:device[_-]?\w+|unknown.*|client[_-]?\w+|android-[0-9a-f]+|esp[_-][0-9a-f]+|localhost|\s*)$", re.IGNORECASE)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent LAN probes from following HTTP 30x redirects off the local subnet."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_LAN_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private and not addr.is_loopback
    except ValueError:
        return False


def is_generic_name(name: str | None) -> bool:
    """Return True if the Deco/router name is a generic placeholder like Device_0001 or empty."""
    if not name or not name.strip():
        return True
    s = name.strip()
    if GENERIC_NAME_RE.match(s):
        return True
    # Bare MAC or IP used as name
    if re.match(r"^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$", s):
        return True
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", s):
        return True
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


def probe_rdns(ip: str, timeout_s: float = 0.4) -> dict[str, str] | None:
    """Reverse DNS / local mDNS PTR lookup for a LAN IP."""
    if not _is_private_ip(ip):
        return None
    old_to = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout_s)
        host, _aliases, _ = socket.gethostbyaddr(ip)
        host = (host or "").strip().rstrip(".")
        if host and host != ip:
            return {"hostname": host, "short_name": host.split(".")[0]}
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(old_to)
    return None


def _fetch_ssdp_xml(location: str, timeout_s: float = 0.8) -> dict[str, str]:
    """Fetch a local LAN SSDP device description XML and extract maker/model/version."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(location)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or not _is_private_ip(parsed.hostname):
            return {}
        req = urllib.request.Request(location, headers={"User-Agent": "netmon-scanner/1.0"})
        with _LAN_OPENER.open(req, timeout=timeout_s) as resp:
            body = resp.read(65536)
        root = ET.fromstring(body)
        info: dict[str, str] = {}
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag in ("friendlyName", "manufacturer", "modelName", "modelNumber", "modelDescription") and elem.text:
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
    """Query UDP 137 NBSTAT for a Windows/NAS/Mac NetBIOS computer name."""
    if not _is_private_ip(ip):
        return None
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
    try:
        req = urllib.request.Request(f"http://{ip}:8060/query/device-info", headers={"User-Agent": "netmon-scanner/1.0"})
        with _LAN_OPENER.open(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                return None
            body = resp.read(32768)
        root = ET.fromstring(body)
        if root.tag != "device-info":
            return None
        fields: dict[str, Any] = {}
        for tag in ("user-device-name", "model-name", "friendly-model-name", "model-number", "software-version", "uptime"):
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


def probe_chromecast(ip: str, timeout_s: float = 0.45) -> dict[str, Any] | None:
    """Read-only Google Cast / Nest device info on port 8008."""
    if not _is_private_ip(ip):
        return None
    try:
        req = urllib.request.Request(f"http://{ip}:8008/setup/eureka_info", headers={"User-Agent": "netmon-scanner/1.0"})
        with _LAN_OPENER.open(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read(32768).decode("utf-8", errors="replace"))
        detail = data.get("detail") or {}
        out = {
            "name": data.get("name", ""),
            "model_name": detail.get("model_name", ""),
            "manufacturer": detail.get("manufacturer", ""),
            "version": data.get("cast_build_revision", ""),
        }
        return out if any(out.values()) else None
    except Exception:
        return None


def probe_sonos(ip: str, timeout_s: float = 0.45) -> dict[str, Any] | None:
    """Read-only Sonos speaker XML description on port 1400."""
    if not _is_private_ip(ip):
        return None
    try:
        req = urllib.request.Request(f"http://{ip}:1400/xml/device_description.xml", headers={"User-Agent": "netmon-scanner/1.0"})
        with _LAN_OPENER.open(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                return None
            root = ET.fromstring(resp.read(65536))
        out: dict[str, str] = {}
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag in ("roomName", "displayName", "modelName", "modelNumber", "softwareVersion") and elem.text:
                out.setdefault(tag, elem.text.strip())
        return out or None
    except Exception:
        return None


def probe_http_banner(ip: str, timeout_s: float = 0.4) -> dict[str, str] | None:
    """Read-only HTTP GET / on port 80 to capture <title> and Server header (printers, NAS, hubs)."""
    if not _is_private_ip(ip):
        return None
    try:
        req = urllib.request.Request(f"http://{ip}/", headers={"User-Agent": "netmon-scanner/1.0"})
        with _LAN_OPENER.open(req, timeout=timeout_s) as resp:
            server = (resp.headers.get("Server") or "").strip()
            body = resp.read(16384).decode("utf-8", errors="replace")
        m = TITLE_RE.search(body)
        title = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
        if title and title.lower() in ("index", "home", "login", "404 not found", "403 forbidden", "error"):
            title = ""
        if title or server:
            return {"title": title[:80], "server": server[:80]}
    except Exception:
        return None
    return None


def probe_bonjour(timeout_s: float = 1.6) -> dict[str, dict[str, Any]]:
    """Browse common Bonjour services on macOS using dns-sd (best-effort, non-blocking)."""
    if not shutil.which("dns-sd"):
        return {}
    services = [
        "_airplay._tcp",
        "_companion-link._tcp",
        "_device-info._tcp",
        "_ipp._tcp",
        "_hap._tcp",
        "_googlecast._tcp",
        "_smb._tcp",
        "_http._tcp",
    ]
    discovered: dict[str, dict[str, Any]] = {}
    per_svc = max(0.25, timeout_s / len(services))
    for svc in services:
        try:
            proc = subprocess.Popen(
                ["dns-sd", "-B", svc, "local."],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            try:
                out, _ = proc.communicate(timeout=per_svc)
            except subprocess.TimeoutExpired:
                proc.terminate()
                out, _ = proc.communicate(timeout=0.4)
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
    rdns: dict[str, Any] | None = None,
    chromecast: dict[str, Any] | None = None,
    sonos: dict[str, Any] | None = None,
    http_banner: dict[str, Any] | None = None,
) -> tuple[str, str, str, str, str]:
    """Combine all probe answers into (best_name, device_type, os_guess, uptime_text, description)."""
    name_low = (deco_name or "").lower()
    b_name = (bonjour or {}).get("name", "")
    b_low = b_name.lower()
    s_friendly = (ssdp or {}).get("friendlyName", "")
    s_model = " ".join(x for x in ((ssdp or {}).get("modelName", ""), (ssdp or {}).get("modelNumber", "")) if x).strip()
    s_text = " ".join(
        str((ssdp or {}).get(k, ""))
        for k in ("friendlyName", "manufacturer", "modelName", "modelNumber", "modelDescription", "server")
    ).lower()

    uptime_text = (roku or {}).get("uptime_text", "")

    # Choose the best human-readable name: explicit friendly names from device APIs/Bonjour first,
    # then non-generic Deco hostname, then NetBIOS / Reverse DNS / HTTP title.
    rich_names = [
        (roku or {}).get("user-device-name"),
        (sonos or {}).get("roomName"),
        (chromecast or {}).get("name"),
        s_friendly,
        b_name,
    ]
    fallback_names = [
        deco_name,
        (netbios or {}).get("name"),
        (rdns or {}).get("short_name"),
        (http_banner or {}).get("title"),
    ]
    best_name = ""
    for cand in rich_names + fallback_names:
        if cand and not is_generic_name(cand):
            best_name = cand.strip()
            break

    if roku:
        model = roku.get("friendly-model-name") or roku.get("model-name") or "Roku"
        mnum = f" ({roku['model-number']})" if roku.get("model-number") else ""
        ver = roku.get("software-version", "")
        os_g = f"Roku OS {ver}".strip()
        return (best_name, "tv", os_g, uptime_text, f"{model}{mnum} · {os_g} (Roku ECP)")

    if sonos:
        model = sonos.get("displayName") or sonos.get("modelName") or "Sonos Speaker"
        ver = sonos.get("softwareVersion", "")
        os_g = f"Sonos OS {ver}".strip()
        return (best_name, "iot", os_g, uptime_text, f"{model} · {os_g} (Sonos API)")

    if chromecast:
        model = chromecast.get("model_name") or "Google Cast"
        ver = chromecast.get("version", "")
        os_g = f"Cast {ver}".strip()
        return (best_name, "tv", os_g, uptime_text, f"{model} · {os_g} (Cast API)")

    if "fire tv" in s_text or "firetv" in name_low or ("tcl" in maker.lower() and "fire" in s_text):
        label = s_model or (f"{maker} TV" if maker and maker != "Private MAC" else "Fire TV")
        return (best_name, "tv", "Fire TV OS", uptime_text, f"{label} · Fire TV OS (SSDP + MAC)")

    if s_model:
        v_type, _ = vendor_hint(maker)
        dev_type = v_type or ("tv" if "tv" in s_text else "other")
        srv = (ssdp or {}).get("server", "")
        return (best_name, dev_type, srv[:48], uptime_text, f"{maker or (ssdp or {}).get('manufacturer', '')} {s_model} (SSDP)".strip())

    if "iphone" in name_low or "iphone" in b_low:
        src = "Bonjour + Private MAC" if (bonjour and is_private) else ("Private Wi-Fi MAC" if is_private else "hostname")
        return (best_name, "phone", "iOS", uptime_text, f"Apple iPhone ({src})")

    if "ipad" in name_low or "ipad" in b_low:
        src = "Bonjour + Private MAC" if (bonjour and is_private) else ("Private Wi-Fi MAC" if is_private else "hostname")
        return (best_name, "tablet", "iPadOS", uptime_text, f"Apple iPad ({src})")

    if any(k in name_low or k in b_low for k in ("macbook", "imac", "mac-mini", "macmini", "mac studio")):
        return (best_name, "laptop", "macOS", uptime_text, "Apple Mac computer (hostname / Bonjour)")

    if "appletv" in name_low or "apple-tv" in name_low or "apple tv" in b_low:
        return (best_name, "tv", "tvOS", uptime_text, "Apple TV (hostname / Bonjour)")

    if "synology" in maker.lower() or "diskstation" in name_low or (netbios and "diskstation" in netbios.get("name", "").lower()):
        return (best_name, "nas", "Synology DSM", uptime_text, "Synology NAS server (MAC + NetBIOS)")

    if any(k in maker.lower() for k in ("brother", "hp", "hewlett", "canon", "epson")) or (bonjour and "_ipp._tcp" in bonjour.get("services", [])):
        extra = f" · {http_banner['title']}" if (http_banner and http_banner.get("title")) else ""
        return (best_name, "printer", "Printer firmware", uptime_text, f"{maker or 'Network'} printer{extra}")

    if netbios and netbios.get("name"):
        v_type, v_desc = vendor_hint(maker)
        wg = f" / {netbios['workgroup']}" if netbios.get("workgroup") else ""
        return (best_name, v_type or "laptop", "Windows / SMB", uptime_text, f"{v_desc or 'SMB host'} · NetBIOS {netbios['name']}{wg}")

    if http_banner and (http_banner.get("title") or http_banner.get("server")):
        v_type, v_desc = vendor_hint(maker)
        detail = http_banner.get("title") or http_banner.get("server")
        return (best_name, v_type or "other", http_banner.get("server", "")[:48], uptime_text, f"{v_desc or maker or 'Network device'} · HTTP: {detail}")

    if maker and maker != "Private MAC":
        v_type, v_desc = vendor_hint(maker)
        return (best_name, v_type or "other", "", uptime_text, f"{v_desc} (MAC OUI: {maker})")

    if is_private:
        return (best_name, "phone", "Mobile / Private MAC", uptime_text, "Randomized Private Wi-Fi MAC (phone, tablet, or laptop)")

    return (best_name, "other", "", uptime_text, "Identified from Deco client list only")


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
    """Look for a known inventory entry with the same non-generic hostname or Bonjour name."""
    candidates = [
        _norm_name(n)
        for n in (hostname, bonjour_name)
        if n and not is_generic_name(n) and _norm_name(n) not in ("iphone", "ipad", "macbook", "imac") and len(_norm_name(n)) >= 4
    ]
    if not candidates:
        return None
    rows = conn.execute(
        "SELECT id, nickname, hostname, bonjour_name FROM devices WHERE id != ? AND status IN ('known', 'trusted')",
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
    rdns_fn=probe_rdns,
    chromecast_fn=probe_chromecast,
    sonos_fn=probe_sonos,
    http_fn=probe_http_banner,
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

            rdns_hit = rdns_fn(ip) if (run_active_probes and ip) else None
            bonjour_hit = None
            for cand in (deco_name, (rdns_hit or {}).get("short_name", "")):
                if cand and _norm_name(cand) in bonjour_map:
                    bonjour_hit = bonjour_map[_norm_name(cand)]
                    break
            ssdp_hit = ssdp_map.get(ip) if ip else None
            netbios_hit = netbios_fn(ip) if (run_active_probes and ip) else None

            should_try_roku = run_active_probes and ip and (
                "roku" in maker.lower() or "roku" in deco_name.lower() or (ssdp_hit and "roku" in str(ssdp_hit.get("server", "")).lower())
            )
            roku_hit = roku_fn(ip) if should_try_roku else None

            should_try_cast = run_active_probes and ip and (
                "google" in maker.lower() or (bonjour_hit and "_googlecast._tcp" in bonjour_hit.get("services", []))
            )
            cast_hit = chromecast_fn(ip) if should_try_cast else None

            should_try_sonos = run_active_probes and ip and (
                "sonos" in maker.lower() or (ssdp_hit and "sonos" in str(ssdp_hit.get("server", "")).lower())
            )
            sonos_hit = sonos_fn(ip) if should_try_sonos else None

            http_hit = http_fn(ip) if (run_active_probes and ip and not roku_hit and not sonos_hit and not cast_hit) else None

            best_name, dev_type, os_guess, uptime_text, confidence_note = infer_identity(
                deco_name, maker, priv, bonjour_hit, ssdp_hit, netbios_hit, roku_hit, rdns_hit, cast_hit, sonos_hit, http_hit
            )
            bonjour_name = (bonjour_hit or {}).get("name", "")
            online_since = _compute_online_since(conn, mac, latest_ts)

            probes: dict[str, Any] = {
                "deco": {"name": deco_name, "node": node, "band": band, "ip": ip, "ts": latest_ts},
                "mac_check": {"mac": mac, "is_private_mac": priv, "maker": maker or "Unknown"},
            }
            if rdns_hit:
                probes["reverse_dns"] = rdns_hit
            if bonjour_hit:
                probes["bonjour"] = bonjour_hit
            if ssdp_hit:
                probes["ssdp"] = ssdp_hit
            if netbios_hit:
                probes["netbios"] = netbios_hit
            if roku_hit:
                probes["roku_ecp"] = roku_hit
            if cast_hit:
                probes["chromecast"] = cast_hit
            if sonos_hit:
                probes["sonos"] = sonos_hit
            if http_hit:
                probes["http_banner"] = http_hit

            alias = conn.execute("SELECT device_id FROM device_macs WHERE mac = ?", (mac,)).fetchone()
            existing = None
            if alias:
                existing = conn.execute("SELECT * FROM devices WHERE id = ?", (alias["device_id"],)).fetchone()
            if not existing:
                existing = conn.execute("SELECT * FROM devices WHERE primary_mac = ?", (mac,)).fetchone()

            if existing:
                existing_probes = {}
                try:
                    existing_probes = json.loads(existing["probes_json"] or "{}")
                except Exception:
                    existing_probes = {}
                existing_probes.update(probes)

                new_nickname = existing["nickname"]
                # Upgrade generic placeholder names (e.g. Device_0001) when protocols discover a real name
                if existing["status"] == "unknown" and best_name and is_generic_name(new_nickname):
                    new_nickname = best_name
                elif existing["status"] == "unknown" and is_generic_name(new_nickname) and maker and maker != "Private MAC":
                    new_nickname = f"{maker} ({mac[-5:]})"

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
                    best_name
                    or (f"{maker} ({mac[-5:]})" if maker and maker != "Private MAC" else (deco_name or f"Unknown {mac[-5:]}"))
                )
                cur = conn.execute(
                    """
                    INSERT INTO devices (
                        primary_mac, nickname, owner, device_type, status, is_private_mac,
                        maker, hostname, bonjour_name, os_guess, uptime_text, confidence_note,
                        last_node, last_band, last_ip, first_seen, online_since, last_seen,
                        probes_json
                    ) VALUES (?, ?, '', ?, 'unknown', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
