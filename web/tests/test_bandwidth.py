"""Tests for Internet bandwidth probe parsing, CSV import, SVG charts, and time-of-day breakdown."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from speedtest_probe import append_csv, parse_network_quality_json, parse_ookla_json
from web.app import app
from web.importer import import_all
from web.queries import get_bandwidth_context


def test_parse_network_quality_and_ookla():
    nq_out = json.dumps(
        {
            "dl_throughput": 912_400_000,
            "ul_throughput": 884_100_000,
            "base_rtt": 3.24,
            "dl_responsiveness": 920.0,
            "ul_responsiveness": 880.0,
            "interface_name": "en0",
        }
    )
    nq = parse_network_quality_json(nq_out)
    assert nq["tool"] == "networkQuality"
    assert nq["down_mbps"] == 912.4
    assert nq["up_mbps"] == 884.1
    assert nq["ping_ms"] == 3.24
    assert nq["rpm"] == 900.0

    ookla_out = json.dumps(
        {
            "download": {"bandwidth": 115_000_000},  # bytes/s -> 920.0 Mbps
            "upload": {"bandwidth": 110_000_000},    # bytes/s -> 880.0 Mbps
            "ping": {"latency": 2.8},
            "server": {"name": "Sonic Fiber", "location": "San Jose, CA"},
        }
    )
    ok = parse_ookla_json(ookla_out)
    assert ok["tool"] == "ookla"
    assert ok["down_mbps"] == 920.0
    assert ok["up_mbps"] == 880.0
    assert ok["ping_ms"] == 2.8
    assert "," not in ok["server"]


def test_bandwidth_import_chart_and_time_of_day(tmp_path: Path, monkeypatch):
    samples = [
        ("2026-12-18T03:00:00", 940.0, 910.0, 2.9),
        ("2026-12-18T09:00:00", 925.0, 900.0, 3.1),
        ("2026-12-18T14:00:00", 910.0, 890.0, 3.3),
        ("2026-12-18T20:00:00", 780.0, 820.0, 4.5),
    ]
    for ts, down, up, ping in samples:
        append_csv(
            {
                "tool": "networkQuality",
                "down_mbps": down,
                "up_mbps": up,
                "ping_ms": ping,
                "rpm": 850.0,
                "server": "en0",
            },
            root=tmp_path,
            now=ts,
        )

    db = tmp_path / "netmon.db"
    counts = import_all(tmp_path, db)
    assert counts["speedtests"] == 4

    bw = get_bandwidth_context(window="today", anchor_day="2026-12-18", db_path=db)
    assert bw["stats"]["count"] == 4
    assert bw["stats"]["down_min"] == 780.0
    assert bw["stats"]["down_max"] == 940.0
    assert bw["chart"]["y_max"] == 1200
    assert bw["chart"]["down_path"].startswith("M")
    assert bw["chart"]["up_path"].startswith("M")
    assert len(bw["time_of_day"]) == 4
    evening = next(r for r in bw["time_of_day"] if "Evening" in r["period"])
    assert evening["down_avg"] == 780.0

    monkeypatch.setenv("NETMON_DIR", str(tmp_path))
    monkeypatch.setenv("NETMON_DB", str(db))
    with TestClient(app) as client:
        r_status = client.get("/")
        assert r_status.status_code == 200
        assert "Internet Bandwidth (Download / Upload)" in r_status.text
        assert "780.0 Mbps" in r_status.text

        r_hist = client.get("/history?window=today")
        assert r_hist.status_code == 200
        assert "Time-of-Day Averages" in r_hist.text
        assert "Evening (18–24)" in r_hist.text
