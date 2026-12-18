"""Read-only SQLite queries and view-model builders for netmon web."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .db import connect, get_db_path, get_netmon_dir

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

        # Recent events (last 8)
        recent_events = [
            {
                "ts": r["ts"],
                "event_type": r["event_type"],
                "message": r["message"],
                "severity": _severity_for_event(r["event_type"]),
            }
            for r in conn.execute(
                "SELECT ts, event_type, message FROM events ORDER BY ts DESC, id DESC LIMIT 8"
            ).fetchall()
        ]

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

        events = [
            {
                "id": r["id"],
                "ts": r["ts"],
                "event_type": r["event_type"],
                "message": r["message"],
                "severity": _severity_for_event(r["event_type"]),
            }
            for r in event_rows
        ]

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

OWNER_CHOICES = ["Thomas", "Lorie", "Ian", "Shared", "Guest", "Unknown"]
TYPE_CHOICES = ["phone", "laptop", "tablet", "tv", "iot", "nas", "printer", "network", "other"]
STATUS_CHOICES = ["trusted", "guest", "unknown", "blocked-in-Deco"]


def get_devices_context(
    owner: str = "all",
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
                       t.owner AS target_owner,
                       (SELECT COUNT(*) FROM device_macs m WHERE m.device_id = d.id) AS mac_count
                FROM devices d
                LEFT JOIN devices t ON t.id = d.suggested_merge_device_id
                ORDER BY
                    CASE d.status WHEN 'unknown' THEN 0 WHEN 'guest' THEN 1 WHEN 'trusted' THEN 2 ELSE 3 END,
                    d.last_seen DESC,
                    d.nickname ASC
                """
            ).fetchall()
        ]

    total_count = len(all_rows)
    unknown_count = sum(1 for r in all_rows if r["status"] == "unknown")
    labeled_count = total_count - unknown_count
    nodes = sorted({r["last_node"] for r in all_rows if r["last_node"]})

    q_low = (q or "").strip().lower()
    filtered = []
    for r in all_rows:
        if owner != "all" and r["owner"].lower() != owner.lower():
            continue
        if node != "all" and r["last_node"] != node:
            continue
        if status != "all" and r["status"] != status:
            continue
        if q_low:
            hay = " ".join(
                str(r.get(k, "") or "")
                for k in ("nickname", "owner", "device_type", "maker", "hostname", "bonjour_name", "os_guess", "last_ip", "primary_mac", "last_node")
            ).lower()
            if q_low not in hay:
                continue
        filtered.append(r)

    # Owner-grouped ordering for Phone Calm Home Utility view (Unknown first)
    group_order = ["Unknown", "Thomas", "Lorie", "Ian", "Shared", "Guest"]
    grouped: list[tuple[str, list[dict[str, Any]]]] = []
    seen_owners = set()
    for grp in group_order:
        items = [r for r in filtered if r["owner"] == grp]
        if items:
            grouped.append((grp, items))
            seen_owners.add(grp)
    # Any custom owners outside the standard list
    for r in filtered:
        if r["owner"] not in seen_owners:
            seen_owners.add(r["owner"])
            grouped.append((r["owner"], [x for x in filtered if x["owner"] == r["owner"]]))

    return {
        "devices": filtered,
        "grouped_devices": grouped,
        "total_count": total_count,
        "unknown_count": unknown_count,
        "labeled_count": labeled_count,
        "nodes": nodes,
        "filter_owner": owner,
        "filter_node": node,
        "filter_status": status,
        "filter_q": q,
        "owner_choices": OWNER_CHOICES,
        "type_choices": TYPE_CHOICES,
        "status_choices": STATUS_CHOICES,
    }


def get_device_detail_context(device_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    db = db_path or get_db_path()
    with connect(db) as conn:
        row = conn.execute(
            """
            SELECT d.*, t.nickname AS target_nickname, t.owner AS target_owner
            FROM devices d
            LEFT JOIN devices t ON t.id = d.suggested_merge_device_id
            WHERE d.id = ?
            """,
            (device_id,),
        ).fetchone()
        if not row:
            return None
        device = dict(row)

        mac_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT mac, is_private_mac, first_seen, last_seen FROM device_macs WHERE device_id = ? ORDER BY last_seen DESC",
                (device_id,),
            ).fetchall()
        ]
        mac_set = {m["mac"] for m in mac_rows}
        mac_set.add(device["primary_mac"])

        # Connection history from deco_clients (deduplicated to node/band transitions)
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
                transitions.append(dict(r))
                last_sig = sig
            if len(transitions) >= 25:
                break

        # Matching events (joins, moves, leaves, watched drops)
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
            event_rows = [
                {
                    "ts": r["ts"],
                    "event_type": r["event_type"],
                    "message": r["message"],
                    "severity": _severity_for_event(r["event_type"]),
                }
                for r in conn.execute(
                    f"""
                    SELECT ts, event_type, message
                    FROM events
                    WHERE {' OR '.join(like_clauses)}
                    ORDER BY ts DESC, id DESC
                    LIMIT 30
                    """,
                    params,
                ).fetchall()
            ]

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
        "owner_choices": OWNER_CHOICES,
        "type_choices": TYPE_CHOICES,
        "status_choices": STATUS_CHOICES,
    }


def update_device(
    device_id: int,
    nickname: str,
    owner: str,
    device_type: str,
    status: str,
    notes: str = "",
    db_path: Path | None = None,
) -> bool:
    db = db_path or get_db_path()
    clean_nick = nickname.strip()
    clean_owner = owner.strip() or "Unknown"
    clean_type = device_type.strip() or "other"
    clean_status = status.strip() or "unknown"
    if clean_owner == "Guest" and clean_status == "unknown":
        clean_status = "guest"
    elif clean_owner not in ("Unknown", "Guest") and clean_status == "unknown":
        clean_status = "trusted"

    with connect(db) as conn:
        cur = conn.execute(
            """
            UPDATE devices
            SET nickname = COALESCE(NULLIF(?, ''), nickname),
                owner = ?,
                device_type = ?,
                status = ?,
                notes = ?,
                suggested_merge_device_id = CASE WHEN ? != 'unknown' THEN NULL ELSE suggested_merge_device_id END
            WHERE id = ?
            """,
            (clean_nick, clean_owner, clean_type, clean_status, notes.strip(), clean_status, device_id),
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

