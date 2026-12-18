"""Incremental importer for netmon CSV logs and events.log into SQLite."""

from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from .db import connect, get_db_path, get_netmon_dir, init_db

EVENT_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+([A-Z0-9_]+)(?:\s+(.*))?$")


def _to_float(val: str | None) -> float | None:
    if val is None:
        return None
    s = val.strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _to_int(val: str | None, default: int = 0) -> int:
    if val is None:
        return default
    s = val.strip()
    if not s:
        return default
    try:
        return int(float(s))
    except ValueError:
        return default


def _read_new_lines(conn: sqlite3.Connection, path: Path) -> tuple[list[str], str | None, int]:
    """Read complete lines appended since last recorded byte offset."""
    key = str(path.resolve())
    size = path.stat().st_size
    row = conn.execute(
        "SELECT byte_offset, header_line FROM import_state WHERE file_path = ?",
        (key,),
    ).fetchone()
    offset = row["byte_offset"] if row else 0
    header = row["header_line"] if row else None

    if offset > size:
        offset = 0
        header = None
    if offset == size:
        return [], header, offset

    with path.open("rb") as f:
        f.seek(offset)
        raw = f.read()

    # Only consume up to the last newline so partial writes from bash are skipped safely.
    last_nl = raw.rfind(b"\n")
    if last_nl == -1:
        return [], header, offset

    consumed = raw[: last_nl + 1]
    new_offset = offset + len(consumed)
    lines = consumed.decode("utf-8", errors="replace").splitlines()
    return lines, header, new_offset


def _save_offset(conn: sqlite3.Connection, path: Path, offset: int, header: str | None = None) -> None:
    conn.execute(
        """
        INSERT INTO import_state (file_path, byte_offset, header_line)
        VALUES (?, ?, ?)
        ON CONFLICT(file_path) DO UPDATE SET
            byte_offset = excluded.byte_offset,
            header_line = COALESCE(excluded.header_line, import_state.header_line)
        """,
        (str(path.resolve()), offset, header),
    )


def _import_probe_csv(conn: sqlite3.Connection, path: Path) -> int:
    lines, header, new_offset = _read_new_lines(conn, path)
    if not lines:
        return 0

    start_idx = 0
    if header is None:
        header = lines[0]
        start_idx = 1
    elif lines[0] == header:
        start_idx = 1

    cols = next(csv.reader([header]))
    rows_to_insert: list[tuple[Any, ...]] = []
    for line in lines[start_idx:]:
        if not line.strip():
            continue
        vals = next(csv.reader(io.StringIO(line)))
        rec = {cols[i]: (vals[i] if i < len(vals) else "") for i in range(len(cols))}
        ts = rec.get("ts", "").strip()
        if not ts or ts == "ts":
            continue

        pub_ms: dict[str, float | None] = {}
        pub_ok = 0
        for col, v in rec.items():
            if col.startswith("ms_"):
                fv = _to_float(v)
                pub_ms[col[3:]] = fv
                if fv is not None:
                    pub_ok += 1

        rows_to_insert.append(
            (
                ts,
                rec.get("state", "UNKNOWN").strip(),
                rec.get("iface", "").strip(),
                rec.get("gateway", "").strip(),
                _to_float(rec.get("gw_ms")),
                _to_float(rec.get("wan_hop_ms")),
                json.dumps(pub_ms, sort_keys=True),
                pub_ok,
                len(pub_ms),
                _to_int(rec.get("dns_router")),
                _to_int(rec.get("dns_direct")),
                rec.get("http_code", "").strip(),
                _to_float(rec.get("http_s")),
                rec.get("http2_code", "").strip(),
                _to_float(rec.get("http2_s")),
                _to_int(rec.get("tcp_443")),
                rec.get("lan_hosts_down", "").strip(),
            )
        )

    if rows_to_insert:
        conn.executemany(
            """
            INSERT OR REPLACE INTO probe_samples (
                ts, state, iface, gateway, gw_ms, wan_hop_ms,
                public_ms_json, public_ok, public_total,
                dns_router, dns_direct, http_code, http_s,
                http2_code, http2_s, tcp_443, lan_hosts_down
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows_to_insert,
        )
    _save_offset(conn, path, new_offset, header)
    return len(rows_to_insert)


def _import_watched_csv(conn: sqlite3.Connection, path: Path) -> int:
    lines, header, new_offset = _read_new_lines(conn, path)
    if not lines:
        return 0
    start_idx = 0
    if header is None:
        header = lines[0]
        start_idx = 1
    elif lines[0] == header:
        start_idx = 1

    rows: list[tuple[Any, ...]] = []
    for line in lines[start_idx:]:
        if not line.strip():
            continue
        vals = next(csv.reader(io.StringIO(line)))
        if len(vals) < 3 or vals[0] == "ts":
            continue
        rows.append((vals[0].strip(), vals[1].strip(), vals[2].strip(), _to_float(vals[3] if len(vals) > 3 else "")))

    if rows:
        conn.executemany(
            "INSERT OR REPLACE INTO watched_samples (ts, device, host, ms) VALUES (?, ?, ?, ?)",
            rows,
        )
    _save_offset(conn, path, new_offset, header)
    return len(rows)


def _import_deco_clients_csv(conn: sqlite3.Connection, path: Path) -> int:
    lines, header, new_offset = _read_new_lines(conn, path)
    if not lines:
        return 0
    start_idx = 0
    if header is None:
        header = lines[0]
        start_idx = 1
    elif lines[0] == header:
        start_idx = 1

    rows: list[tuple[Any, ...]] = []
    for line in lines[start_idx:]:
        if not line.strip():
            continue
        vals = next(csv.reader(io.StringIO(line)))
        if len(vals) < 6 or vals[0] == "ts":
            continue
        ts, node, name, mac, ip, band = [v.strip() for v in vals[:6]]
        if not mac:
            continue
        rows.append((ts, node, name, mac.upper(), ip, band))

    if rows:
        conn.executemany(
            "INSERT OR REPLACE INTO deco_clients (ts, node, name, mac, ip, band) VALUES (?, ?, ?, ?, ?, ?)",
            rows,
        )
    _save_offset(conn, path, new_offset, header)
    return len(rows)


def _import_deco_wifi_csv(conn: sqlite3.Connection, path: Path) -> int:
    lines, header, new_offset = _read_new_lines(conn, path)
    if not lines:
        return 0
    start_idx = 0
    if header is None:
        header = lines[0]
        start_idx = 1
    elif lines[0] == header:
        start_idx = 1

    rows: list[tuple[Any, ...]] = []
    for line in lines[start_idx:]:
        if not line.strip():
            continue
        vals = next(csv.reader(io.StringIO(line)))
        if len(vals) < 6 or vals[0] == "ts":
            continue
        rows.append(
            (
                vals[0].strip(),
                vals[1].strip(),
                vals[2].strip(),
                _to_int(vals[3]),
                _to_int(vals[4]),
                _to_int(vals[5]),
                vals[6].strip() if len(vals) > 6 else "",
            )
        )

    if rows:
        conn.executemany(
            """
            INSERT OR REPLACE INTO deco_wifi (
                ts, since, radio, handshakes_started, handshakes_finished, disconnects, stuck_clients
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    _save_offset(conn, path, new_offset, header)
    return len(rows)


def _import_events_log(conn: sqlite3.Connection, path: Path) -> int:
    lines, header, new_offset = _read_new_lines(conn, path)
    if not lines:
        return 0

    rows: list[tuple[str, str, str, str]] = []
    for line in lines:
        raw = line.strip()
        if not raw:
            continue
        m = EVENT_RE.match(raw)
        if m:
            ts = m.group(1).replace(" ", "T")
            etype = m.group(2)
            msg = (m.group(3) or "").strip()
        else:
            ts = ""
            etype = "INFO"
            msg = raw
        rows.append((ts, etype, msg, raw))

    if rows:
        conn.executemany(
            "INSERT OR IGNORE INTO events (ts, event_type, message, raw_line) VALUES (?, ?, ?, ?)",
            rows,
        )
    _save_offset(conn, path, new_offset, header)
    return len(rows)


def _import_speedtest_csv(conn: sqlite3.Connection, path: Path) -> int:
    lines, header, new_offset = _read_new_lines(conn, path)
    if not lines:
        return 0
    start_idx = 0
    if header is None:
        header = lines[0]
        start_idx = 1
    elif lines[0] == header:
        start_idx = 1

    rows: list[tuple[Any, ...]] = []
    for line in lines[start_idx:]:
        if not line.strip():
            continue
        vals = next(csv.reader(io.StringIO(line)))
        if len(vals) < 4 or vals[0] == "ts":
            continue
        down = _to_float(vals[2])
        up = _to_float(vals[3])
        if down is None or up is None:
            continue
        rows.append(
            (
                vals[0].strip(),
                vals[1].strip(),
                down,
                up,
                _to_float(vals[4] if len(vals) > 4 else ""),
                _to_float(vals[5] if len(vals) > 5 else ""),
                vals[6].strip() if len(vals) > 6 else "",
            )
        )

    if rows:
        conn.executemany(
            """
            INSERT OR REPLACE INTO speedtests (ts, tool, down_mbps, up_mbps, ping_ms, rpm, server)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    _save_offset(conn, path, new_offset, header)
    return len(rows)


def import_all(netmon_dir: Path | None = None, db_path: Path | None = None) -> dict[str, int]:
    """Scan netmon logs/ directory and import any newly appended rows into SQLite."""
    root = netmon_dir or get_netmon_dir()
    db = db_path or get_db_path()
    init_db(db)

    logdir = root / "logs"
    counts = {"probes": 0, "watched": 0, "deco_clients": 0, "deco_wifi": 0, "speedtests": 0, "events": 0}
    if not logdir.exists():
        return counts

    with connect(db) as conn:
        for path in sorted(logdir.glob("netmon-*-v2.csv")):
            counts["probes"] += _import_probe_csv(conn, path)
        for path in sorted(logdir.glob("devices-*.csv")):
            counts["watched"] += _import_watched_csv(conn, path)
        for path in sorted(logdir.glob("deco-clients-*.csv")):
            counts["deco_clients"] += _import_deco_clients_csv(conn, path)
        for path in sorted(logdir.glob("deco-wifi-*.csv")):
            counts["deco_wifi"] += _import_deco_wifi_csv(conn, path)
        for path in sorted(logdir.glob("speedtest-*.csv")):
            counts["speedtests"] += _import_speedtest_csv(conn, path)
        events_path = logdir / "events.log"
        if events_path.exists():
            counts["events"] += _import_events_log(conn, events_path)
    return counts


if __name__ == "__main__":
    result = import_all()
    print(json.dumps(result, indent=2))
