"""Tests for Phase 1 importer, SQLite queries, and FastAPI views."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from web.app import app
from web.importer import import_all
from web.queries import get_status_context


def _seed_sample_logs(root: Path, stuck_radio: bool = False) -> None:
    logs = root / "logs"
    inc = root / "incidents"
    logs.mkdir(parents=True, exist_ok=True)
    inc.mkdir(parents=True, exist_ok=True)

    (logs / "netmon-2026-12-17-v2.csv").write_text(
        "ts,state,iface,gateway,gw_ms,wan_hop_ms,ms_1.1.1.1,ms_8.8.8.8,ms_9.9.9.9,"
        "dns_router,dns_direct,http_code,http_s,http2_code,http2_s,tcp_443,lan_hosts_down\n"
        "2026-12-17T14:20:00,OK,en0,192.168.68.1,1.2,8.4,11.0,12.5,14.1,1,1,200,0.044,204,0.051,1,\n"
        "2026-12-17T14:20:10,OK,en0,192.168.68.1,1.3,8.6,10.8,12.1,13.9,1,1,200,0.042,204,0.049,1,\n",
        encoding="utf-8",
    )

    (logs / "devices-2026-12-17.csv").write_text(
        "ts,device,host,ms\n"
        "2026-12-17T14:20:00,living-room-tv,192.168.68.40,4.2\n"
        "2026-12-17T14:20:10,living-room-tv,192.168.68.40,\n",
        encoding="utf-8",
    )

    (logs / "deco-clients-2026-12-17.csv").write_text(
        "ts,node,name,mac,ip,band\n"
        "2026-12-17T14:20:00,Office,TomG-IPhone17,6A-4F-11-9C-2B-08,192.168.68.104,band5\n"
        "2026-12-17T14:20:00,Basement,RokuUltra,D8-31-34-55-21-90,192.168.68.45,band2_4\n",
        encoding="utf-8",
    )

    finished = 0 if stuck_radio else 5
    started = 14 if stuck_radio else 5
    stuck = "aa:bb:cc:dd:ee:ff" if stuck_radio else ""
    (logs / "deco-wifi-2026-12-17.csv").write_text(
        "ts,since,radio,handshakes_started,handshakes_finished,disconnects,stuck_clients\n"
        f"2026-12-17T14:20:00,14:17:00,5GHz,{started},{finished},2,{stuck}\n"
        "2026-12-17T14:20:00,14:17:00,2.4GHz,3,3,0,\n",
        encoding="utf-8",
    )

    (logs / "events.log").write_text(
        "2026-12-17 14:10:00 START netmon pid 123 interval 10s\n"
        "2026-12-17 14:15:00 DECO_CLIENT_JOINED TomG-IPhone17 6A-4F-11-9C-2B-08 on Office band5\n"
        "2026-12-17 14:20:00 DEVICE_DOWN living-room-tv 192.168.68.40\n",
        encoding="utf-8",
    )

    (inc / "20261217-142000-start-TCP_FAIL.txt").write_text(
        "### start-TCP_FAIL at Thu Dec 17 14:20:00\ngateway=192.168.68.1\n",
        encoding="utf-8",
    )


def test_incremental_import_is_idempotent(tmp_path: Path):
    _seed_sample_logs(tmp_path)
    db = tmp_path / "netmon.db"

    first = import_all(tmp_path, db)
    assert first == {"probes": 2, "watched": 2, "deco_clients": 2, "deco_wifi": 2, "speedtests": 0, "events": 3}

    # Re-running with no new lines imports 0 rows
    second = import_all(tmp_path, db)
    assert second == {"probes": 0, "watched": 0, "deco_clients": 0, "deco_wifi": 0, "speedtests": 0, "events": 0}

    # Appending a new row imports only the delta
    with (tmp_path / "logs" / "netmon-2026-12-17-v2.csv").open("a", encoding="utf-8") as f:
        f.write("2026-12-17T14:20:20,OK,en0,192.168.68.1,1.1,8.2,10.5,12.0,13.5,1,1,200,0.041,204,0.048,1,\n")
    third = import_all(tmp_path, db)
    assert third["probes"] == 1


def test_stuck_radio_surfaces_even_when_internet_ok(tmp_path: Path):
    _seed_sample_logs(tmp_path, stuck_radio=True)
    db = tmp_path / "netmon.db"
    import_all(tmp_path, db)

    ctx = get_status_context(db, tmp_path)
    assert ctx["badge"] == "DECO_RADIO_STUCK"
    assert ctx["tone"] == "warn"
    assert len(ctx["stuck_radios"]) == 1
    assert any(i["kind"] == "DECO_RADIO_STUCK" for i in ctx["open_incidents"])


def test_routes_and_incident_viewer(tmp_path: Path, monkeypatch):
    _seed_sample_logs(tmp_path, stuck_radio=False)
    db = tmp_path / "netmon.db"
    monkeypatch.setenv("NETMON_DIR", str(tmp_path))
    monkeypatch.setenv("NETMON_DB", str(db))

    with TestClient(app) as client:
        r = client.get("/")
        assert r.status_code == 200
        assert "STATE: OK" in r.text
        assert "Home network is healthy" in r.text
        assert "Probe Pipeline" in r.text

        p = client.get("/partials/status")
        assert p.status_code == 200
        assert "Deco Mesh Nodes" in p.text

        h = client.get("/history?window=today&category=all")
        assert h.status_code == 200
        assert "living-room-tv" in h.text
        assert "20261217-142000-start-TCP_FAIL.txt" in h.text

        inc = client.get("/incidents/20261217-142000-start-TCP_FAIL.txt")
        assert inc.status_code == 200
        assert "start-TCP_FAIL" in inc.text

        bad = client.get("/incidents/..%2Fnetmon.conf")
        assert bad.status_code == 404

        assert '/static/favicon.svg' in r.text
        fav_svg = client.get("/static/favicon.svg")
        assert fav_svg.status_code == 200
        assert "<svg" in fav_svg.text
        fav_ico = client.get("/favicon.ico")
        assert fav_ico.status_code == 200
        assert "<svg" in fav_ico.text


def test_connect_closes_connection_without_fd_leak(tmp_path: Path):
    import sqlite3
    import pytest
    from web.db import connect, init_db

    db = tmp_path / "fd_test.db"
    init_db(db)
    for _ in range(60):
        with connect(db) as conn:
            conn.execute("SELECT 1").fetchone()
    # Exiting the context manager must have closed the underlying connection
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")

