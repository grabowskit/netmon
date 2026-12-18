"""Tests for Phase 2 device inventory, full IEEE OUI lookup, multi-protocol probes, Known/Unknown UI, and enriched Recent Events."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from web.app import app
from web.importer import import_all
from web.oui import is_private_mac, lookup_maker, normalize_mac, vendor_hint
from web.queries import get_device_detail_context, get_devices_context, get_status_context
from web.scanner import sync_inventory


def test_oui_and_private_mac_detection():
    assert normalize_mac("d8-31-34-55-21-90") == "D8:31:34:55:21:90"
    assert is_private_mac("0A:CF:B9:F7:BD:ED") is True   # bit 1 (0x02) set
    assert is_private_mac("E2:91:04:7D:5A:33") is True   # bit 1 (0x02) set
    assert is_private_mac("48:3F:DA:49:72:17") is False  # real Espressif MAC
    assert lookup_maker("48:3F:DA:49:72:17") == "Espressif"
    assert lookup_maker("D8:31:34:55:21:90") == "Roku"
    assert lookup_maker("0A:CF:B9:F7:BD:ED") == "Private MAC"
    dev_type, desc = vendor_hint("Espressif")
    assert dev_type == "iot"
    assert "ESP32" in desc


def _seed_deco_clients(root: Path, rows: list[str], events: list[str] | None = None) -> None:
    logs = root / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    header = "ts,node,name,mac,ip,band\n"
    (logs / "deco-clients-2026-12-18.csv").write_text(header + "\n".join(rows) + "\n", encoding="utf-8")
    if events:
        (logs / "events.log").write_text("\n".join(events) + "\n", encoding="utf-8")


def test_scanner_combines_protocols_and_upgrades_generic_names(tmp_path: Path):
    _seed_deco_clients(
        tmp_path,
        [
            "2026-12-18T14:20:00,Basement,Device_7217,48-3F-DA-49-72-17,192.168.68.192,band2_4",
            "2026-12-18T14:20:00,Basement,RokuUltra,D8-31-34-55-21-90,192.168.68.45,band2_4",
            "2026-12-18T14:20:00,Office,Device_1400,00-0E-58-12-34-56,192.168.68.60,band5",
            "2026-12-18T14:20:00,Office,diskstation,00-11-32-8A-4C-01,192.168.68.10,wired",
        ],
    )
    db = tmp_path / "netmon.db"
    import_all(tmp_path, db)

    stats = sync_inventory(
        db,
        tmp_path,
        run_active_probes=True,
        ssdp_fn=lambda: {},
        bonjour_fn=lambda: {},
        netbios_fn=lambda ip: {"name": "DISKSTATION", "workgroup": "WORKGROUP"} if ip == "192.168.68.10" else None,
        roku_fn=lambda ip: {
            "user-device-name": "Basement Roku",
            "friendly-model-name": "Roku Ultra",
            "model-number": "4802X",
            "software-version": "14.1",
            "uptime_s": 530400,
            "uptime_text": "6d 3h",
        }
        if ip == "192.168.68.45"
        else None,
        rdns_fn=lambda ip: {"hostname": "garage-plug.lan", "short_name": "garage-plug"} if ip == "192.168.68.192" else None,
        chromecast_fn=lambda _ip: None,
        sonos_fn=lambda ip: {
            "roomName": "Living Room",
            "displayName": "Sonos Beam (Gen 2)",
            "softwareVersion": "16.3",
        }
        if ip == "192.168.68.60"
        else None,
        http_fn=lambda _ip: None,
    )
    assert stats["created"] == 4

    ctx = get_devices_context(db_path=db)
    by_mac = {d["primary_mac"]: d for d in ctx["devices"]}

    # Generic Device_7217 upgraded via Reverse DNS + Espressif OUI description
    esp = by_mac["48:3F:DA:49:72:17"]
    assert esp["nickname"] == "garage-plug"
    assert esp["maker"] == "Espressif"
    assert "ESP32" in esp["confidence_note"]

    # Sonos generic Device_1400 upgraded via Sonos API
    sonos = by_mac["00:0E:58:12:34:56"]
    assert sonos["nickname"] == "Living Room"
    assert "Sonos Beam" in sonos["confidence_note"]
    assert "16.3" in sonos["os_guess"]

    # Roku ECP model + version + uptime
    roku = by_mac["D8:31:34:55:21:90"]
    assert roku["nickname"] == "Basement Roku"
    assert "4802X" in roku["confidence_note"]
    assert roku["uptime_text"] == "6d 3h"


def test_known_unknown_workflow_and_enriched_recent_events(tmp_path: Path, monkeypatch):
    _seed_deco_clients(
        tmp_path,
        [
            "2026-12-18T14:20:00,Basement,Device_7217,48-3F-DA-49-72-17,192.168.68.192,wired",
            "2026-12-18T14:20:00,Upstairs,Work-iPhone,6A-4F-11-9C-2B-08,192.168.68.118,band5",
        ],
        events=[
            "2026-12-18 14:45:23 DECO_CLIENT_LEFT Device_7217 48-3F-DA-49-72-17 (was on basement wired)",
            "2026-12-18 14:42:19 DECO_CLIENT_MOVED Work-iPhone 6A-4F-11-9C-2B-08 basement -> Office (band5)",
        ],
    )
    db = tmp_path / "netmon.db"
    monkeypatch.setenv("NETMON_DIR", str(tmp_path))
    monkeypatch.setenv("NETMON_DB", str(db))

    with TestClient(app) as client:
        r = client.get("/devices")
        assert r.status_code == 200
        assert "Mark Known" in r.text
        assert "Thomas" not in r.text
        assert "Lorie" not in r.text

        ctx = get_devices_context(db_path=db)
        esp = next(d for d in ctx["devices"] if d["primary_mac"] == "48:3F:DA:49:72:17")
        phone = next(d for d in ctx["devices"] if d["primary_mac"] == "6A:4F:11:9C:2B-08" or d["primary_mac"] == "6A:4F:11:9C:2B:08")

        # Rename & mark Espressif device known
        upd = client.post(
            f"/devices/{esp['id']}/update",
            data={
                "nickname": "Basement Smart Plug",
                "device_type": "iot",
                "status": "known",
                "notes": "ESP32 plug",
            },
            follow_redirects=False,
        )
        assert upd.status_code == 303

        # Mark phone known via 1-click Mark Known
        qc = client.post(
            f"/devices/{phone['id']}/quick-claim",
            data={"status": "known", "next_url": "/devices"},
            follow_redirects=False,
        )
        assert qc.status_code == 303

        # Check Recent Events enrichment on Status page
        st = get_status_context(db, tmp_path)
        ev_left = next(e for e in st["recent_events"] if e["event_type"] == "DECO_CLIENT_LEFT")
        assert "Basement Smart Plug" in ev_left["device_label"]
        assert "Espressif" in ev_left["device_label"]
        assert ev_left["display_message"] == "left basement wired"
        assert ev_left["device_id"] == esp["id"]

        ev_moved = next(e for e in st["recent_events"] if e["event_type"] == "DECO_CLIENT_MOVED")
        assert "Work-iPhone" in ev_moved["device_label"]
        assert "5 GHz" in ev_moved["display_message"]
        assert "→" in ev_moved["display_message"]

        # Simulate rotated private MAC for Work-iPhone
        with (tmp_path / "logs" / "deco-clients-2026-12-18.csv").open("a", encoding="utf-8") as f:
            f.write("2026-12-18T14:50:00,Office,Work-iPhone,E2-91-04-7D-5A-33,192.168.68.120,band5\n")
            f.write("2026-12-18T14:50:00,Basement,Device_7217,48-3F-DA-49-72-17,192.168.68.192,wired\n")

        import_all(tmp_path, db)
        sync_stats = sync_inventory(db, tmp_path, run_active_probes=False)
        assert sync_stats["private_matches"] == 1

        ctx2 = get_devices_context(db_path=db)
        rotated = next(d for d in ctx2["devices"] if d["primary_mac"] == "E2:91:04:7D:5A:33")
        assert rotated["suggested_merge_device_id"] == phone["id"]

        merge = client.post(
            f"/devices/{rotated['id']}/confirm-merge",
            data={"target_device_id": str(phone["id"]), "next_url": f"/devices/{phone['id']}"},
            follow_redirects=False,
        )
        assert merge.status_code == 303

        detail = get_device_detail_context(phone["id"], db)
        assert detail is not None
        assert len(detail["macs"]) == 2


def test_refresh_oui_csv_and_status(tmp_path: Path, monkeypatch):
    import io
    import urllib.request
    from web.oui import get_oui_status, refresh_oui_csv

    csv_bytes = (
        "Registry,Assignment,Organization Name,Organization Address\n"
        "MA-L,9453FF,NewVendor Corp.,123 Main St\n"
        "MA-L,483FDA,Espressif Inc.,Shanghai\n"
    ).encode("utf-8")

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.close()

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=25.0: _FakeResp(csv_bytes))

    dest = tmp_path / "oui.csv"
    res = refresh_oui_csv(dest=dest, min_entries=2)
    assert res["entries"] == 2
    assert lookup_maker("94:53:FF:45:BC:71", oui_file=dest) == "NewVendor"
    st = get_oui_status(oui_file=dest)
    assert st["source"] == "IEEE oui.csv"
    assert st["entries"] == 2

