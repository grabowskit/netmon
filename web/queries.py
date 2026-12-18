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
