"""SQLite database schema and connection helpers for netmon web."""

from __future__ import annotations

from contextlib import contextmanager
import os
import sqlite3
from pathlib import Path

DEFAULT_NETMON_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = Path(__file__).resolve().parent / "netmon.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS probe_samples (
    ts TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    iface TEXT,
    gateway TEXT,
    gw_ms REAL,
    wan_hop_ms REAL,
    public_ms_json TEXT,
    public_ok INTEGER DEFAULT 0,
    public_total INTEGER DEFAULT 0,
    dns_router INTEGER DEFAULT 0,
    dns_direct INTEGER DEFAULT 0,
    http_code TEXT,
    http_s REAL,
    http2_code TEXT,
    http2_s REAL,
    tcp_443 INTEGER DEFAULT 0,
    lan_hosts_down TEXT
);

CREATE TABLE IF NOT EXISTS watched_samples (
    ts TEXT NOT NULL,
    device TEXT NOT NULL,
    host TEXT,
    ms REAL,
    PRIMARY KEY (ts, device)
);
CREATE INDEX IF NOT EXISTS idx_watched_device_ts ON watched_samples (device, ts);

CREATE TABLE IF NOT EXISTS deco_clients (
    ts TEXT NOT NULL,
    node TEXT,
    name TEXT,
    mac TEXT NOT NULL,
    ip TEXT,
    band TEXT,
    PRIMARY KEY (ts, mac)
);
CREATE INDEX IF NOT EXISTS idx_deco_clients_ts ON deco_clients (ts);

CREATE TABLE IF NOT EXISTS deco_wifi (
    ts TEXT NOT NULL,
    since TEXT,
    radio TEXT NOT NULL,
    handshakes_started INTEGER DEFAULT 0,
    handshakes_finished INTEGER DEFAULT 0,
    disconnects INTEGER DEFAULT 0,
    stuck_clients TEXT,
    PRIMARY KEY (ts, radio)
);
CREATE INDEX IF NOT EXISTS idx_deco_wifi_ts ON deco_wifi (ts);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL,
    message TEXT NOT NULL,
    raw_line TEXT NOT NULL,
    UNIQUE (ts, raw_line)
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS idx_events_type ON events (event_type);

CREATE TABLE IF NOT EXISTS import_state (
    file_path TEXT PRIMARY KEY,
    byte_offset INTEGER NOT NULL DEFAULT 0,
    header_line TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    primary_mac TEXT UNIQUE NOT NULL,
    nickname TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT 'Unknown',
    device_type TEXT NOT NULL DEFAULT 'other',
    status TEXT NOT NULL DEFAULT 'unknown',
    is_private_mac INTEGER NOT NULL DEFAULT 0,
    maker TEXT DEFAULT '',
    hostname TEXT DEFAULT '',
    bonjour_name TEXT DEFAULT '',
    os_guess TEXT DEFAULT '',
    uptime_text TEXT DEFAULT '',
    confidence_note TEXT DEFAULT '',
    last_node TEXT DEFAULT '',
    last_band TEXT DEFAULT '',
    last_ip TEXT DEFAULT '',
    first_seen TEXT DEFAULT '',
    online_since TEXT DEFAULT '',
    last_seen TEXT DEFAULT '',
    suggested_merge_device_id INTEGER,
    notes TEXT DEFAULT '',
    probes_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS device_macs (
    mac TEXT PRIMARY KEY,
    device_id INTEGER NOT NULL,
    is_private_mac INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT DEFAULT '',
    last_seen TEXT DEFAULT '',
    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_device_macs_device_id ON device_macs (device_id);

CREATE TABLE IF NOT EXISTS speedtests (
    ts TEXT PRIMARY KEY,
    tool TEXT DEFAULT '',
    down_mbps REAL NOT NULL,
    up_mbps REAL NOT NULL,
    ping_ms REAL,
    rpm REAL,
    server TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_speedtests_ts ON speedtests (ts);
"""


def get_netmon_dir() -> Path:
    return Path(os.environ.get("NETMON_DIR", str(DEFAULT_NETMON_DIR))).resolve()


def get_db_path() -> Path:
    return Path(os.environ.get("NETMON_DB", str(DEFAULT_DB_PATH))).resolve()


@contextmanager
def connect(db_path: Path | None = None):
    """Context manager that commits on success, rolls back on error, and ALWAYS closes the connection."""
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    with connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.executescript(SCHEMA_SQL)
