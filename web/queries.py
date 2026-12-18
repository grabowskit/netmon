"""Read-only SQLite queries and view-model builders for netmon web."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .db import connect, get_db_path, get_netmon_dir
from .oui import is_private_mac, lookup_maker, normalize_mac
from .scanner import is_generic_name

MAC_FIND_RE = re.compile(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b")
BAND_LABELS = {"band2_4": "2.4 GHz", "band5": "5 GHz", "band6": "6 GHz", "wired": "wired"}

STATE_LABELS = {
    "OK": ("Home network is healthy", "ok"),
    "DEGRADED": ("Connection is degraded", "warn"),
    "NO_ROUTE": ("No default route on Mac mini", "error"),
    "LAN_DOWN": ("Router unreachable on LAN", "error"),
    "WAN_DOWN": ("ISP / WAN link is down", "error"),
    "DNS_DOWN": ("DNS resolution is down", "error"),
    "DNS_ROUTER_DOWN": ("Router DNS proxy is failing", "error"),
    "TCP_FAIL": ("New TCP connections are failing", "error"),
    "HTTP_FAIL": ("HTTPS requests are failing", "error"),
}

EVENT_CATEGORIES = {
    "outage": ("OUTAGE_START", "OUTAGE_CHANGE", "OUTAGE_END", "GAP"),
    "radio": ("DECO_RADIO_STUCK", "DECO_RADIO_OK", "DECO_LOG_GAP"),
    "device": ("DEVICE_DOWN", "DEVICE_UP", "LINK_LOCAL", "LAN_HOST_DOWN", "LAN_HOST_UP"),
    "deco": ("DECO_CLIENT_JOINED", "DECO_CLIENT_MOVED", "DECO_CLIENT_LEFT"),
}


def _http_ok(code: str | None) -> bool:
    return bool(code) and (code.startswith("2") or code.startswith("3"))


def build_sparkline_path(values: list[float | None], width: int = 104, height: int = 24) -> str:
    """Return an SVG path string for a list of numeric samples."""
    pts = [v for v in values if v is not None]
    if len(pts) < 2:
        return ""
    if len(pts) > 48:
        step = len(pts) / 48.0
        pts = [pts[int(i * step)] for i in range(48)]
    lo, hi = min(pts), max(pts)
    span = max(0.5, hi - lo)
    coords = []
    for i, v in enumerate(pts):
        x = 2.0 + (i / (len(pts) - 1)) * (width - 4.0)
        y = (height - 3.0) - ((v - lo) / span) * (height - 6.0)
        coords.append(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}")
    return " ".join(coords)


def _severity_for_event(etype: str) -> str:
    if etype in ("OUTAGE_START", "OUTAGE_CHANGE", "LAN_HOST_DOWN", "LINK_LOCAL"):
        return "error"
    if etype in ("DECO_RADIO_STUCK", "DEVICE_DOWN", "GAP", "DECO_LOG_GAP"):
        return "warn"
    if etype in ("OUTAGE_END", "DECO_RADIO_OK", "LAN_HOST_UP", "DEVICE_UP"):
        return "ok"
    return "info"


def _clean_bands(text: str) -> str:
    out = text
    for raw, nice in BAND_LABELS.items():
        out = re.sub(rf"\b{re.escape(raw)}\b", nice, out)
    return out


def _enrich_events(conn: sqlite3.Connection, rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    """Attach resolved device names, IEEE vendors, links, and clean prose to events."""
    if not rows:
        return []

    dev_by_mac: dict[str, dict[str, Any]] = {}
    for d in conn.execute(
        "SELECT id, primary_mac, nickname, maker, os_guess, device_type, status, is_private_mac FROM devices"
    ).fetchall():
        info = dict(d)
        dev_by_mac[normalize_mac(info["primary_mac"])] = info
    for m in conn.execute("SELECT mac, device_id FROM device_macs").fetchall():
        norm = normalize_mac(m["mac"])
        if norm not in dev_by_mac:
            drow = conn.execute(
                "SELECT id, primary_mac, nickname, maker, os_guess, device_type, status, is_private_mac FROM devices WHERE id = ?",
                (m["device_id"],),
            ).fetchone()
            if drow:
                dev_by_mac[norm] = dict(drow)

    enriched: list[dict[str, Any]] = []
    for r in rows:
        etype = r["event_type"]
        msg = r["message"]
        clean_msg = _clean_bands(msg)
        device_id = None
        device_label = ""
        device_meta = ""
        display_msg = clean_msg

        mac_match = MAC_FIND_RE.search(msg)
        if mac_match:
            raw_mac = mac_match.group(1)
            norm_mac = normalize_mac(raw_mac)
            dev = dev_by_mac.get(norm_mac)
            maker = (dev["maker"] if dev and dev.get("maker") else lookup_maker(norm_mac)) or ""
            priv = bool(dev["is_private_mac"]) if dev else is_private_mac(norm_mac)

            if dev:
                device_id = dev["id"]
                nick = dev["nickname"]
                if is_generic_name(nick) and maker and maker != "Private MAC":
                    device_label = f"{maker} ({norm_mac[-5:]})"
                elif maker and maker != "Private MAC" and maker.lower() not in nick.lower():
                    device_label = f"{nick} ({maker})"
                elif priv and "private" not in nick.lower():
                    device_label = f"{nick} (Private MAC)"
                else:
                    device_label = nick
                parts = [p for p in (dev.get("os_guess"), maker if maker and maker != "Private MAC" else ("Private MAC" if priv else ""), norm_mac) if p]
                device_meta = " · ".join(parts)
            else:
                prefix_name = msg[: mac_match.start()].strip()
                if prefix_name and not is_generic_name(prefix_name):
                    device_label = f"{prefix_name} ({maker})" if maker and maker.lower() not in prefix_name.lower() else prefix_name
                elif maker and maker != "Private MAC":
                    device_label = f"{maker} device ({norm_mac[-5:]})"
                elif priv:
                    device_label = f"Private MAC device ({norm_mac[-5:]})"
                else:
                    device_label = prefix_name or norm_mac
                device_meta = f"{maker} · {norm_mac}" if maker else norm_mac

            # Turn Deco client join/move/leave lines into clean readable actions
            after_mac = _clean_bands(msg[mac_match.end() :]).strip()
            if etype == "DECO_CLIENT_JOINED":
                loc = after_mac[3:].strip() if after_mac.lower().startswith("on ") else after_mac
                display_msg = f"joined {loc}"
            elif etype == "DECO_CLIENT_LEFT":
                loc = after_mac.strip("() ")
                if loc.lower().startswith("was on "):
                    loc = loc[7:]
                display_msg = f"left {loc}"
            elif etype == "DECO_CLIENT_MOVED":
                display_msg = f"moved {after_mac.replace('->', '→')}"
            elif etype == "LINK_LOCAL":
                display_msg = f"no DHCP lease ({after_mac})"

        enriched.append(
            {
                "id": r["id"] if "id" in r.keys() else None,
                "ts": r["ts"],
                "event_type": etype,
                "message": msg,
                "display_message": display_msg,
                "device_id": device_id,
                "device_label": device_label,
                "device_meta": device_meta,
                "severity": _severity_for_event(etype),
            }
        )
    return enriched


def get_status_context(db_path: Path | None = None, netmon_dir: Path | None = None) -> dict[str, Any]:
    db = db_path or get_db_path()
    root = netmon_dir or get_netmon_dir()

    with connect(db) as conn:
        latest = conn.execute(
            "SELECT * FROM probe_samples ORDER BY ts DESC LIMIT 1"
        ).fetchone()

        # 24h probe history for sparklines (relative to latest sample or now)
        if latest:
            ref_ts = latest["ts"]
            try:
                ref_dt = datetime.fromisoformat(ref_ts)
            except ValueError:
                ref_dt = datetime.now()
        else:
            ref_dt = datetime.now()
        since_24h = (ref_dt - timedelta(hours=24)).isoformat(timespec="seconds")

        samples_24h = conn.execute(
            """
            SELECT ts, state, gw_ms, wan_hop_ms, public_ms_json, http_s, http2_s
            FROM probe_samples
            WHERE ts >= ?
            ORDER BY ts ASC
            """,
            (since_24h,),
        ).fetchall()

        # Latest Deco client snapshot grouped by node
        latest_deco_ts_row = conn.execute("SELECT MAX(ts) AS ts FROM deco_clients").fetchone()
        latest_deco_ts = latest_deco_ts_row["ts"] if latest_deco_ts_row else None
        deco_nodes: list[dict[str, Any]] = []
        total_deco_clients = 0
        if latest_deco_ts:
            node_rows = conn.execute(
                """
                SELECT node, COUNT(*) AS cnt,
                       SUM(CASE WHEN band LIKE '%2.4%' OR band = 'band2_4' THEN 1 ELSE 0 END) AS c24,
                       SUM(CASE WHEN band LIKE '%5%' OR band = 'band5' THEN 1 ELSE 0 END) AS c5,
                       SUM(CASE WHEN band LIKE '%6%' OR band = 'band6' THEN 1 ELSE 0 END) AS c6,
                       SUM(CASE WHEN band = 'wired' THEN 1 ELSE 0 END) AS cwired
                FROM deco_clients
                WHERE ts = ?
                GROUP BY node
                ORDER BY cnt DESC, node ASC
                """,
                (latest_deco_ts,),
            ).fetchall()
            for r in node_rows:
                total_deco_clients += r["cnt"]
                deco_nodes.append(dict(r))

        # Deco Wi-Fi radio handshakes (latest poll + 24h totals)
        latest_wifi_ts_row = conn.execute("SELECT MAX(ts) AS ts FROM deco_wifi").fetchone()
        latest_wifi_ts = latest_wifi_ts_row["ts"] if latest_wifi_ts_row else None
        radios: list[dict[str, Any]] = []
        stuck_radios: list[dict[str, Any]] = []
        if latest_wifi_ts:
            wifi_rows = conn.execute(
                """
                SELECT radio, handshakes_started, handshakes_finished, disconnects, stuck_clients, ts
                FROM deco_wifi
                WHERE ts = ?
                ORDER BY radio ASC
                """,
                (latest_wifi_ts,),
            ).fetchall()
            for r in wifi_rows:
                item = dict(r)
                is_stuck = item["handshakes_started"] >= 10 and item["handshakes_finished"] == 0
                item["is_stuck"] = is_stuck
                radios.append(item)
                if is_stuck:
                    stuck_radios.append(item)

        # Open incidents: check if latest OUTAGE_START is newer than latest OUTAGE_END
        open_incidents: list[dict[str, Any]] = []
        last_outage_start = conn.execute(
            "SELECT ts, message FROM events WHERE event_type = 'OUTAGE_START' ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        last_outage_end = conn.execute(
            "SELECT ts FROM events WHERE event_type = 'OUTAGE_END' ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        if last_outage_start and (not last_outage_end or last_outage_start["ts"] > last_outage_end["ts"]):
            open_incidents.append(
                {
                    "kind": "OUTAGE",
                    "severity": "error",
                    "title": "Active network outage",
                    "ts": last_outage_start["ts"],
                    "detail": last_outage_start["message"],
                }
            )
        for sr in stuck_radios:
            open_incidents.append(
                {
                    "kind": "DECO_RADIO_STUCK",
                    "severity": "warn",
                    "title": f"Main Deco {sr['radio']} radio stuck",
                    "ts": sr["ts"],
                    "detail": f"{sr['handshakes_started']} handshakes started, 0 finished"
                    + (f" (stuck: {sr['stuck_clients']})" if sr["stuck_clients"] else ""),
                }
            )

        # Watched devices latest status
        watched_latest = conn.execute(
            """
            SELECT w.device, w.host, w.ms, w.ts
            FROM watched_samples w
            INNER JOIN (
                SELECT device, MAX(ts) AS max_ts FROM watched_samples GROUP BY device
            ) m ON w.device = m.device AND w.ts = m.max_ts
            ORDER BY w.device ASC
            """
        ).fetchall()

        # Unclaimed devices & private MAC rotation suggestions for inline triage
        unknown_devices = [
            dict(r)
            for r in conn.execute(
                """
                SELECT d.id, d.nickname, d.primary_mac, d.maker, d.is_private_mac,
                       d.last_node, d.last_band, d.last_ip, d.first_seen, d.confidence_note,
                       d.suggested_merge_device_id,
                       t.nickname AS target_nickname, t.owner AS target_owner
                FROM devices d
                LEFT JOIN devices t ON t.id = d.suggested_merge_device_id
                WHERE d.status = 'unknown'
                ORDER BY (d.suggested_merge_device_id IS NOT NULL) DESC, d.last_seen DESC
                LIMIT 6
                """
            ).fetchall()
        ]
        unknown_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM devices WHERE status = 'unknown'"
        ).fetchone()["cnt"]

        # Recent events (last 8), enriched with resolved device names & vendors
        recent_rows = conn.execute(
            "SELECT id, ts, event_type, message FROM events ORDER BY ts DESC, id DESC LIMIT 8"
        ).fetchall()
        recent_events = _enrich_events(conn, recent_rows)

    # Build layers pipeline + sparklines
    gw_series = [r["gw_ms"] for r in samples_24h]
    wan_series = [r["wan_hop_ms"] for r in samples_24h]
    http_series = [
        (r["http_s"] * 1000.0) if r["http_s"] is not None else None
        for r in samples_24h
    ]
    pub_series: list[float | None] = []
    for r in samples_24h:
        try:
            d = json.loads(r["public_ms_json"] or "{}")
            vals = [v for v in d.values() if v is not None]
            pub_series.append(sum(vals) / len(vals) if vals else None)
        except Exception:
            pub_series.append(None)

    layers: list[dict[str, Any]] = []
    if latest:
        pub_avg = pub_series[-1] if pub_series else None
        http_ms = (latest["http_s"] * 1000.0) if latest["http_s"] is not None else None
        http_ok = _http_ok(latest["http_code"]) or _http_ok(latest["http2_code"])
        layers = [
            {
                "code": "L1",
                "name": "Router (LAN)",
                "ok": latest["gw_ms"] is not None,
                "metric": f"{latest['gw_ms']:.1f} ms" if latest["gw_ms"] is not None else "FAIL",
                "sub": latest["gateway"] or "gateway",
                "spark": build_sparkline_path(gw_series),
            },
            {
                "code": "L2",
                "name": "ISP / WAN",
                "ok": latest["public_ok"] > 0,
                "metric": (
                    f"{latest['wan_hop_ms']:.1f} ms"
                    if latest["wan_hop_ms"] is not None
                    else (f"{pub_avg:.1f} ms" if pub_avg is not None else "FAIL")
                ),
                "sub": f"{latest['public_ok']}/{latest['public_total']} public IPs",
                "spark": build_sparkline_path(wan_series if any(v is not None for v in wan_series) else pub_series),
            },
            {
                "code": "L3",
                "name": "DNS",
                "ok": bool(latest["dns_router"] and latest["dns_direct"]),
                "warn": bool(latest["dns_direct"] and not latest["dns_router"]),
                "metric": "OK" if (latest["dns_router"] and latest["dns_direct"]) else ("Router FAIL" if latest["dns_direct"] else "FAIL"),
                "sub": f"router={'ok' if latest['dns_router'] else 'fail'} · direct={'ok' if latest['dns_direct'] else 'fail'}",
                "spark": build_sparkline_path(pub_series),
            },
            {
                "code": "L4",
                "name": "TCP :443 & HTTPS",
                "ok": bool(latest["tcp_443"] and http_ok),
                "metric": f"{http_ms:.0f} ms" if http_ms is not None and http_ok else "FAIL",
                "sub": f"tcp={'ok' if latest['tcp_443'] else 'fail'} · http={latest['http_code'] or 'err'}",
                "spark": build_sparkline_path(http_series),
            },
        ]

    # Top-level verdict: surface stuck Deco radio even if internet probes are OK
    if not latest:
        headline, tone, badge = "Waiting for netmon samples", "info", "NO_DATA"
        summary = "No rows found in logs/netmon-*-v2.csv yet. Make sure netmon.sh is running."
    elif stuck_radios and latest["state"] == "OK":
        radio_names = ", ".join(r["radio"] for r in stuck_radios)
        headline = f"Deco {radio_names} Wi-Fi radio is stuck"
        tone = "warn"
        badge = "DECO_RADIO_STUCK"
        summary = (
            "Internet probes from the Mac mini are passing, but the main Deco radio is starting "
            "Wi-Fi handshakes without finishing them."
        )
    else:
        st = latest["state"]
        headline, tone = STATE_LABELS.get(st, (f"State: {st}", "warn"))
        badge = f"STATE: {st}"
        if st == "OK":
            summary = (
                f"All 4 network layers are passing"
                + (f" · {len(deco_nodes)} Deco nodes · {total_deco_clients} clients online." if deco_nodes else ".")
            )
        else:
            summary = f"Lowest failing layer is {st}. Check the probe pipeline and open incidents below."

    return {
        "latest": dict(latest) if latest else None,
        "headline": headline,
        "tone": tone,
        "badge": badge,
        "summary": summary,
        "layers": layers,
        "deco_nodes": deco_nodes,
        "total_deco_clients": total_deco_clients,
        "latest_deco_ts": latest_deco_ts,
        "radios": radios,
        "stuck_radios": stuck_radios,
        "open_incidents": open_incidents,
        "watched_latest": [dict(r) for r in watched_latest],
        "unknown_devices": unknown_devices,
        "unknown_count": unknown_count,
        "bandwidth": get_bandwidth_context(window="24h", db_path=db),
        "recent_events": recent_events,
        "samples_24h_count": len(samples_24h),
        "incidents_dir_exists": (root / "incidents").exists(),
    }


def get_history_context(
    window: str = "today",
    category: str = "all",
    day: str | None = None,
    db_path: Path | None = None,
    netmon_dir: Path | None = None,
) -> dict[str, Any]:
    db = db_path or get_db_path()
    root = netmon_dir or get_netmon_dir()

    with connect(db) as conn:
        # Determine anchor date (latest data date or today)
        latest_row = conn.execute(
            "SELECT MAX(ts) AS ts FROM (SELECT ts FROM probe_samples UNION ALL SELECT ts FROM events)"
        ).fetchone()
        if day:
            anchor_day = day
        elif latest_row and latest_row["ts"]:
            anchor_day = latest_row["ts"][:10]
        else:
            anchor_day = datetime.now().strftime("%Y-%m-%d")

        if window == "7d":
            try:
                end_dt = datetime.strptime(anchor_day, "%Y-%m-%d")
            except ValueError:
                end_dt = datetime.now()
            start_ts = (end_dt - timedelta(days=6)).strftime("%Y-%m-%dT00:00:00")
            end_ts = f"{anchor_day}T23:59:59"
        else:
            start_ts = f"{anchor_day}T00:00:00"
            end_ts = f"{anchor_day}T23:59:59"

        # Events query
        params: list[Any] = [start_ts, end_ts]
        cat_clause = ""
        if category in EVENT_CATEGORIES:
            types = EVENT_CATEGORIES[category]
            placeholders = ",".join("?" for _ in types)
            cat_clause = f" AND event_type IN ({placeholders})"
            params.extend(types)

        event_rows = conn.execute(
            f"""
            SELECT id, ts, event_type, message
            FROM events
            WHERE ts >= ? AND ts <= ? {cat_clause}
            ORDER BY ts DESC, id DESC
            LIMIT 200
            """,
            params,
        ).fetchall()

        events = _enrich_events(conn, event_rows)

        # Watched devices reachability summary (replaces report.sh)
        watched_rows = conn.execute(
            """
            SELECT device, host,
                   COUNT(*) AS total,
                   SUM(CASE WHEN ms IS NOT NULL THEN 1 ELSE 0 END) AS ok_count,
                   AVG(ms) AS avg_ms,
                   MAX(ms) AS max_ms
            FROM watched_samples
            WHERE ts >= ? AND ts <= ?
            GROUP BY device, host
            ORDER BY device ASC
            """,
            (start_ts, end_ts),
        ).fetchall()

        watched_summary = []
        for r in watched_rows:
            total = r["total"] or 0
            ok_cnt = r["ok_count"] or 0
            watched_summary.append(
                {
                    "device": r["device"],
                    "host": r["host"],
                    "total": total,
                    "reachable_pct": (100.0 * ok_cnt / total) if total else 0.0,
                    "missed": total - ok_cnt,
                    "avg_ms": r["avg_ms"],
                    "max_ms": r["max_ms"],
                }
            )

        # Deco radio totals for the window
        wifi_summary = [
            dict(r)
            for r in conn.execute(
                """
                SELECT radio,
                       SUM(handshakes_started) AS started,
                       SUM(handshakes_finished) AS finished,
                       SUM(disconnects) AS disconnects
                FROM deco_wifi
                WHERE ts >= ? AND ts <= ?
                GROUP BY radio
                ORDER BY radio ASC
                """,
                (start_ts, end_ts),
            ).fetchall()
        ]

        # Probe state breakdown
        state_breakdown = [
            dict(r)
            for r in conn.execute(
                """
                SELECT state, COUNT(*) AS cnt
                FROM probe_samples
                WHERE ts >= ? AND ts <= ?
                GROUP BY state
                ORDER BY cnt DESC
                """,
                (start_ts, end_ts),
            ).fetchall()
        ]

    # Incident snapshots on disk
    inc_dir = root / "incidents"
    snapshots: list[dict[str, Any]] = []
    if inc_dir.exists():
        for p in sorted(inc_dir.glob("*.txt"), reverse=True)[:30]:
            snapshots.append({"name": p.name, "size": p.stat().st_size})

    return {
        "window": window,
        "category": category,
        "anchor_day": anchor_day,
        "events": events,
        "watched_summary": watched_summary,
        "wifi_summary": wifi_summary,
        "state_breakdown": state_breakdown,
        "bandwidth": get_bandwidth_context(window=window, anchor_day=anchor_day, db_path=db),
        "snapshots": snapshots,
    }


def read_incident_snapshot(name: str, netmon_dir: Path | None = None) -> str | None:
    """Safely read an incident snapshot file by basename (no path traversal)."""
    if "/" in name or "\\" in name or ".." in name or not name.endswith(".txt"):
        return None
    root = netmon_dir or get_netmon_dir()
    path = (root / "incidents" / name).resolve()
    inc_root = (root / "incidents").resolve()
    if inc_root not in path.parents or not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


# ==================== PHASE 2: DEVICE INVENTORY ====================

TYPE_CHOICES = ["phone", "laptop", "tablet", "tv", "iot", "nas", "printer", "network", "other"]
STATUS_CHOICES = ["known", "unknown"]


def _is_known_status(status: str | None) -> bool:
    return (status or "").lower() in ("known", "trusted", "guest")


def get_devices_context(
    node: str = "all",
    status: str = "all",
    q: str = "",
    db_path: Path | None = None,
) -> dict[str, Any]:
    db = db_path or get_db_path()
    with connect(db) as conn:
        all_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT d.*,
                       t.nickname AS target_nickname,
                       (SELECT COUNT(*) FROM device_macs m WHERE m.device_id = d.id) AS mac_count
                FROM devices d
                LEFT JOIN devices t ON t.id = d.suggested_merge_device_id
                ORDER BY
                    CASE WHEN d.status = 'unknown' THEN 0 ELSE 1 END,
                    d.last_seen DESC,
                    d.nickname ASC
                """
            ).fetchall()
        ]

    for r in all_rows:
        r["is_known"] = _is_known_status(r.get("status"))
        r["status_label"] = "known" if r["is_known"] else "unknown"
        r["band_label"] = BAND_LABELS.get(r.get("last_band") or "", r.get("last_band") or "—")

    total_count = len(all_rows)
    unknown_count = sum(1 for r in all_rows if not r["is_known"])
    known_count = total_count - unknown_count
    nodes = sorted({r["last_node"] for r in all_rows if r["last_node"]})

    q_low = (q or "").strip().lower()
    filtered = []
    for r in all_rows:
        if node != "all" and r["last_node"] != node:
            continue
        if status == "known" and not r["is_known"]:
            continue
        if status == "unknown" and r["is_known"]:
            continue
        if q_low:
            hay = " ".join(
                str(r.get(k, "") or "")
                for k in ("nickname", "device_type", "maker", "hostname", "bonjour_name", "os_guess", "confidence_note", "last_ip", "primary_mac", "last_node")
            ).lower()
            if q_low not in hay:
                continue
        filtered.append(r)

    # Phone Calm Home Utility view: simply Unknown first, then Known
    grouped: list[tuple[str, list[dict[str, Any]]]] = []
    unk_list = [r for r in filtered if not r["is_known"]]
    kn_list = [r for r in filtered if r["is_known"]]
    if unk_list:
        grouped.append(("Unknown", unk_list))
    if kn_list:
        grouped.append(("Known", kn_list))

    return {
        "devices": filtered,
        "grouped_devices": grouped,
        "total_count": total_count,
        "unknown_count": unknown_count,
        "known_count": known_count,
        "labeled_count": known_count,
        "nodes": nodes,
        "filter_node": node,
        "filter_status": status,
        "filter_q": q,
        "type_choices": TYPE_CHOICES,
        "status_choices": STATUS_CHOICES,
    }


def get_device_detail_context(device_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    db = db_path or get_db_path()
    with connect(db) as conn:
        row = conn.execute(
            """
            SELECT d.*, t.nickname AS target_nickname
            FROM devices d
            LEFT JOIN devices t ON t.id = d.suggested_merge_device_id
            WHERE d.id = ?
            """,
            (device_id,),
        ).fetchone()
        if not row:
            return None
        device = dict(row)
        device["is_known"] = _is_known_status(device.get("status"))
        device["status_label"] = "known" if device["is_known"] else "unknown"
        device["band_label"] = BAND_LABELS.get(device.get("last_band") or "", device.get("last_band") or "—")

        mac_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT mac, is_private_mac, first_seen, last_seen FROM device_macs WHERE device_id = ? ORDER BY last_seen DESC",
                (device_id,),
            ).fetchall()
        ]
        mac_set = {m["mac"] for m in mac_rows}
        mac_set.add(device["primary_mac"])

        placeholders = ",".join("?" for _ in mac_set)
        raw_hist = conn.execute(
            f"""
            SELECT ts, node, band, ip, mac
            FROM deco_clients
            WHERE UPPER(REPLACE(mac, '-', ':')) IN ({placeholders})
            ORDER BY ts DESC
            LIMIT 120
            """,
            list(mac_set),
        ).fetchall()

        transitions: list[dict[str, Any]] = []
        last_sig = None
        for r in raw_hist:
            sig = (r["node"], r["band"], r["ip"])
            if sig != last_sig:
                item = dict(r)
                item["band"] = BAND_LABELS.get(item["band"] or "", item["band"] or "")
                transitions.append(item)
                last_sig = sig
            if len(transitions) >= 25:
                break

        like_clauses = []
        params: list[Any] = []
        for m in mac_set:
            like_clauses.append("raw_line LIKE ?")
            params.append(f"%{m}%")
            like_clauses.append("raw_line LIKE ?")
            params.append(f"%{m.replace(':', '-')}%")
        if device["hostname"]:
            like_clauses.append("raw_line LIKE ?")
            params.append(f"%{device['hostname']}%")
        if device["last_ip"]:
            like_clauses.append("raw_line LIKE ?")
            params.append(f"%{device['last_ip']}%")

        event_rows = []
        if like_clauses:
            raw_ev = conn.execute(
                f"""
                SELECT id, ts, event_type, message
                FROM events
                WHERE {' OR '.join(like_clauses)}
                ORDER BY ts DESC, id DESC
                LIMIT 30
                """,
                params,
            ).fetchall()
            event_rows = _enrich_events(conn, raw_ev)

    try:
        probes = json.loads(device.get("probes_json") or "{}")
    except Exception:
        probes = {}

    return {
        "device": device,
        "macs": mac_rows,
        "probes": probes,
        "transitions": transitions,
        "events": event_rows,
        "type_choices": TYPE_CHOICES,
        "status_choices": STATUS_CHOICES,
    }


def update_device(
    device_id: int,
    nickname: str,
    device_type: str,
    status: str,
    notes: str = "",
    db_path: Path | None = None,
) -> bool:
    db = db_path or get_db_path()
    clean_nick = nickname.strip()
    clean_type = device_type.strip() or "other"
    clean_status = "known" if _is_known_status(status) else "unknown"

    with connect(db) as conn:
        cur = conn.execute(
            """
            UPDATE devices
            SET nickname = COALESCE(NULLIF(?, ''), nickname),
                device_type = ?,
                status = ?,
                notes = ?,
                suggested_merge_device_id = CASE WHEN ? = 'known' THEN NULL ELSE suggested_merge_device_id END
            WHERE id = ?
            """,
            (clean_nick, clean_type, clean_status, notes.strip(), clean_status, device_id),
        )
        return cur.rowcount > 0


def set_device_status(device_id: int, status: str, db_path: Path | None = None) -> bool:
    """Fast single-query toggle between known and unknown without scanning logs."""
    db = db_path or get_db_path()
    clean_status = "known" if _is_known_status(status) else "unknown"
    with connect(db) as conn:
        cur = conn.execute(
            """
            UPDATE devices
            SET status = ?,
                suggested_merge_device_id = CASE WHEN ? = 'known' THEN NULL ELSE suggested_merge_device_id END
            WHERE id = ?
            """,
            (clean_status, clean_status, device_id),
        )
        return cur.rowcount > 0


def merge_private_mac_device(new_device_id: int, target_device_id: int, db_path: Path | None = None) -> bool:
    """Confirm a rotated private MAC belongs to an existing inventory device and merge it."""
    if new_device_id == target_device_id:
        return False
    db = db_path or get_db_path()
    with connect(db) as conn:
        src = conn.execute("SELECT * FROM devices WHERE id = ?", (new_device_id,)).fetchone()
        dst = conn.execute("SELECT * FROM devices WHERE id = ?", (target_device_id,)).fetchone()
        if not src or not dst:
            return False

        # Reassign all MAC aliases from src to dst
        conn.execute("UPDATE device_macs SET device_id = ? WHERE device_id = ?", (target_device_id, new_device_id))
        conn.execute(
            """
            INSERT OR REPLACE INTO device_macs (mac, device_id, is_private_mac, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            (src["primary_mac"], target_device_id, src["is_private_mac"], src["first_seen"], src["last_seen"]),
        )
        # Update dst with newest seen location/IP/probes
        conn.execute(
            """
            UPDATE devices
            SET last_node = CASE WHEN ? != '' THEN ? ELSE last_node END,
                last_band = CASE WHEN ? != '' THEN ? ELSE last_band END,
                last_ip = CASE WHEN ? != '' THEN ? ELSE last_ip END,
                last_seen = CASE WHEN ? > last_seen THEN ? ELSE last_seen END
            WHERE id = ?
            """,
            (
                src["last_node"], src["last_node"],
                src["last_band"], src["last_band"],
                src["last_ip"], src["last_ip"],
                src["last_seen"], src["last_seen"],
                target_device_id,
            ),
        )
        conn.execute("DELETE FROM devices WHERE id = ?", (new_device_id,))
        return True


# ==================== INTERNET BANDWIDTH CHARTS ====================

def _nice_ceil(value: float) -> int:
    """Round a peak Mbps value up to a clean chart ceiling (e.g., 100, 250, 500, 1000, 1200)."""
    if value <= 50:
        return 50
    for step in (100, 200, 300, 500, 750, 1000, 1200, 1500, 2000, 2500, 5000, 10000):
        if value <= step:
            return step
    return int(((value // 1000) + 1) * 1000)


def build_bandwidth_chart(
    rows: list[dict[str, Any]],
    width: int = 680,
    height: int = 190,
) -> dict[str, Any]:
    """Build inline SVG paths, gridlines, ticks, and hover points for Download/Upload Mbps."""
    if not rows:
        return {"width": width, "height": height, "down_path": "", "up_path": "", "points": [], "y_ticks": [], "x_ticks": [], "y_max": 0}

    pad_l, pad_r, pad_t, pad_b = 46, 14, 14, 26
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    peak = max(max(float(r["down_mbps"]), float(r["up_mbps"])) for r in rows)
    y_max = _nice_ceil(peak * 1.08)

    def y_of(mbps: float) -> float:
        ratio = max(0.0, min(1.0, mbps / y_max)) if y_max else 0.0
        return pad_t + plot_h * (1.0 - ratio)

    n = len(rows)
    points: list[dict[str, Any]] = []
    down_coords: list[str] = []
    up_coords: list[str] = []

    for i, r in enumerate(rows):
        x = pad_l + (plot_w / 2.0 if n == 1 else (i / (n - 1)) * plot_w)
        yd = y_of(float(r["down_mbps"]))
        yu = y_of(float(r["up_mbps"]))
        ts = str(r["ts"])
        label = ts[11:16] if len(ts) >= 16 else ts
        points.append(
            {
                "x": round(x, 1),
                "y_down": round(yd, 1),
                "y_up": round(yu, 1),
                "ts": ts,
                "label": label,
                "down_mbps": round(float(r["down_mbps"]), 1),
                "up_mbps": round(float(r["up_mbps"]), 1),
                "ping_ms": r.get("ping_ms"),
            }
        )
        cmd = "M" if i == 0 else "L"
        down_coords.append(f"{cmd}{x:.1f},{yd:.1f}")
        up_coords.append(f"{cmd}{x:.1f},{yu:.1f}")

    y_ticks = []
    for frac in (0.0, 0.333, 0.667, 1.0):
        val = int(round(y_max * frac))
        y_ticks.append({"val": val, "y": round(y_of(val), 1)})

    x_ticks = []
    if n == 1:
        x_ticks.append({"x": points[0]["x"], "label": points[0]["label"], "anchor": "middle"})
    else:
        idxs = [0, n // 2, n - 1] if n >= 3 else [0, n - 1]
        for pos, idx in enumerate(idxs):
            anchor = "start" if pos == 0 else ("end" if pos == len(idxs) - 1 else "middle")
            ts = points[idx]["ts"]
            lbl = ts[5:16].replace("T", " ") if len(ts) >= 16 and rows[0]["ts"][:10] != rows[-1]["ts"][:10] else points[idx]["label"]
            x_ticks.append({"x": points[idx]["x"], "label": lbl, "anchor": anchor})

    return {
        "width": width,
        "height": height,
        "pad_l": pad_l,
        "pad_r": pad_r,
        "down_path": " ".join(down_coords) if n >= 2 else "",
        "up_path": " ".join(up_coords) if n >= 2 else "",
        "points": points,
        "y_ticks": y_ticks,
        "x_ticks": x_ticks,
        "y_max": y_max,
    }


def get_bandwidth_context(
    window: str = "24h",
    anchor_day: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    db = db_path or get_db_path()
    with connect(db) as conn:
        latest_row = conn.execute(
            "SELECT * FROM speedtests ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        latest = dict(latest_row) if latest_row else None

        if not latest:
            return {
                "latest": None,
                "rows": [],
                "stats": None,
                "chart": build_bandwidth_chart([]),
                "time_of_day": [],
            }

        if window == "7d":
            day = anchor_day or latest["ts"][:10]
            try:
                end_dt = datetime.strptime(day, "%Y-%m-%d")
            except ValueError:
                end_dt = datetime.now()
            start_ts = (end_dt - timedelta(days=6)).strftime("%Y-%m-%dT00:00:00")
            end_ts = f"{day}T23:59:59"
        elif window == "today":
            day = anchor_day or latest["ts"][:10]
            start_ts = f"{day}T00:00:00"
            end_ts = f"{day}T23:59:59"
        else:  # 24h relative to latest sample
            try:
                ref_dt = datetime.fromisoformat(latest["ts"])
            except ValueError:
                ref_dt = datetime.now()
            start_ts = (ref_dt - timedelta(hours=24)).isoformat(timespec="seconds")
            end_ts = latest["ts"]

        rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT ts, tool, down_mbps, up_mbps, ping_ms, rpm, server
                FROM speedtests
                WHERE ts >= ? AND ts <= ?
                ORDER BY ts ASC
                """,
                (start_ts, end_ts),
            ).fetchall()
        ]

    if not rows:
        return {
            "latest": latest,
            "rows": [],
            "stats": None,
            "chart": build_bandwidth_chart([]),
            "time_of_day": [],
        }

    downs = [float(r["down_mbps"]) for r in rows]
    ups = [float(r["up_mbps"]) for r in rows]
    stats = {
        "count": len(rows),
        "down_avg": round(sum(downs) / len(downs), 1),
        "down_min": round(min(downs), 1),
        "down_max": round(max(downs), 1),
        "up_avg": round(sum(ups) / len(ups), 1),
        "up_min": round(min(ups), 1),
        "up_max": round(max(ups), 1),
    }

    # Time-of-day buckets so fiber evening/peak dips stand out immediately
    buckets = [
        ("Overnight (00–06)", 0, 6),
        ("Morning (06–12)", 6, 12),
        ("Afternoon (12–18)", 12, 18),
        ("Evening (18–24)", 18, 24),
    ]
    time_of_day = []
    for label, h_lo, h_hi in buckets:
        b_downs, b_ups = [], []
        for r in rows:
            try:
                hr = int(str(r["ts"])[11:13])
            except (ValueError, IndexError):
                continue
            if h_lo <= hr < h_hi:
                b_downs.append(float(r["down_mbps"]))
                b_ups.append(float(r["up_mbps"]))
        if b_downs:
            time_of_day.append(
                {
                    "period": label,
                    "count": len(b_downs),
                    "down_avg": round(sum(b_downs) / len(b_downs), 1),
                    "up_avg": round(sum(b_ups) / len(b_ups), 1),
                }
            )

    return {
        "latest": latest,
        "rows": rows,
        "stats": stats,
        "chart": build_bandwidth_chart(rows),
        "time_of_day": time_of_day,
    }


