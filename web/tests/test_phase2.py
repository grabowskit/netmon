"""Tests for Phase 2 device inventory, OUI/private-MAC detection, probes, and claim/merge flows."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from web.app import app
from web.importer import import_all
from web.oui import is_private_mac, lookup_maker, normalize_mac
from web.queries import get_device_detail_context, get_devices_context, update_device
from web.scanner import sync_inventory


def test_oui_and_private_mac_detection():
    assert normalize_mac("d8-31-34-55-21-90") == "D8:31:34:55:21:90"
    assert is_private_mac("6A:4F:11:9C:2B:08") is True   # bit 1 (0x02) set
    assert is_private_mac("E2:91:04:7D:5A:33") is True   # bit 1 (0x02) set
    assert is_private_mac("D8:31:34:55:21:90") is False  # real Roku MAC
    assert lookup_maker("D8:31:34:55:21:90") == "Roku"
    assert lookup_maker("24:6F:28:9A:11:7E") == "Espressif"
    assert lookup_maker("6A:4F:11:9C:2B:08") == "Private MAC"


def _seed_deco_clients(root: Path, rows: list[str]) -> None:
    logs = root / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    header = "ts,node,name,mac,ip,band\n"
    (logs / "deco-clients-2026-12-17.csv").write_text(header + "\n".join(rows) + "\n", encoding="utf-8")


def test_scanner_combines_probes_and_infers_identity(tmp_path: Path):
    _seed_deco_clients(
        tmp_path,
        [
            "2026-12-17T14:20:00,Basement,RokuUltra,D8-31-34-55-21-90,192.168.68.45,band2_4",
            "2026-12-17T14:20:00,Office,TCL-65Q750G,A4-3B-FA-19-44-12,192.168.68.40,band5",
            "2026-12-17T14:20:00,Office,diskstation,00-11-32-8A-4C-01,192.168.68.10,wired",
        ],
    )
    db = tmp_path / "netmon.db"
    import_all(tmp_path, db)

    stats = sync_inventory(
        db,
        tmp_path,
        run_active_probes=True,
        ssdp_fn=lambda: {
            "192.168.68.40": {"friendlyName": "Living Room TCL TV", "manufacturer": "TCL", "modelDescription": "Fire TV"},
        },
        bonjour_fn=lambda: {},
        netbios_fn=lambda ip: {"name": "DISKSTATION", "workgroup": "WORKGROUP"} if ip == "192.168.68.10" else None,
        roku_fn=lambda ip: {
            "user-device-name": "Basement Roku",
            "friendly-model-name": "Roku Ultra",
            "software-version": "14.1",
            "uptime_s": 530400,
            "uptime_text": "6d 3h",
        }
        if ip == "192.168.68.45"
        else None,
    )
    assert stats["created"] == 3

    ctx = get_devices_context(db_path=db)
    by_mac = {d["primary_mac"]: d for d in ctx["devices"]}

    roku = by_mac["D8:31:34:55:21:90"]
    assert roku["nickname"] == "Basement Roku"
    assert roku["device_type"] == "tv"
    assert "Roku OS 14.1" in roku["os_guess"]
    assert roku["uptime_text"] == "6d 3h"

    tv = by_mac["A4:3B:FA:19:44:12"]
    assert tv["os_guess"] == "Fire TV OS"
    assert tv["device_type"] == "tv"

    nas = by_mac["00:11:32:8A:4C:01"]
    assert nas["device_type"] == "nas"
    assert nas["maker"] == "Synology"


def test_claim_rename_and_private_mac_merge_flow(tmp_path: Path, monkeypatch):
    _seed_deco_clients(
        tmp_path,
        [
            "2026-12-17T14:20:00,Upstairs,Lorie-IPhone-17,6A-4F-11-9C-2B-08,192.168.68.118,band5",
            "2026-12-17T14:20:00,Basement,,24-6F-28-9A-11-7E,192.168.68.192,band2_4",
        ],
    )
    db = tmp_path / "netmon.db"
    monkeypatch.setenv("NETMON_DIR", str(tmp_path))
    monkeypatch.setenv("NETMON_DB", str(db))

    with TestClient(app) as client:
        r = client.get("/devices")
        assert r.status_code == 200
        assert "Lorie-IPhone-17" in r.text
        assert "2 unknown" in r.text

        ctx = get_devices_context(db_path=db)
        lorie = next(d for d in ctx["devices"] if d["primary_mac"] == "6A:4F:11:9C:2B:08")
        stranger = next(d for d in ctx["devices"] if d["primary_mac"] == "24:6F:28:9A:11:7E")

        # Claim and rename Lorie's iPhone via Device Detail form
        upd = client.post(
            f"/devices/{lorie['id']}/update",
            data={
                "nickname": "Lorie's iPhone 17",
                "owner": "Lorie",
                "device_type": "phone",
                "status": "trusted",
                "notes": "Uses Apple Private Wi-Fi",
            },
            follow_redirects=False,
        )
        assert upd.status_code == 303

        # Mark unknown Espressif as Guest via quick-claim
        qc = client.post(
            f"/devices/{stranger['id']}/quick-claim",
            data={"owner": "Guest", "status": "guest", "next_url": "/devices"},
            follow_redirects=False,
        )
        assert qc.status_code == 303

        # Now simulate Lorie's iPhone returning with a NEW rotated private MAC!
        with (tmp_path / "logs" / "deco-clients-2026-12-17.csv").open("a", encoding="utf-8") as f:
            f.write("2026-12-17T14:25:00,Office,Lorie-IPhone-17,E2-91-04-7D-5A-33,192.168.68.120,band5\n")
            f.write("2026-12-17T14:25:00,Basement,,24-6F-28-9A-11-7E,192.168.68.192,band2_4\n")

        import_all(tmp_path, db)
        sync_stats = sync_inventory(db, tmp_path, run_active_probes=False)
        assert sync_stats["private_matches"] == 1

        ctx2 = get_devices_context(db_path=db)
        rotated = next(d for d in ctx2["devices"] if d["primary_mac"] == "E2:91:04:7D:5A:33")
        assert rotated["suggested_merge_device_id"] == lorie["id"]

        # Confirm the rotated private MAC belongs to Lorie's iPhone
        merge = client.post(
            f"/devices/{rotated['id']}/confirm-merge",
            data={"target_device_id": str(lorie["id"]), "next_url": f"/devices/{lorie['id']}"},
            follow_redirects=False,
        )
        assert merge.status_code == 303

        detail = get_device_detail_context(lorie["id"], db)
        assert detail is not None
        assert len(detail["macs"]) == 2
        assert detail["device"]["last_node"] == "Office"
        assert detail["device"]["last_ip"] == "192.168.68.120"

        # Verify Device Detail page renders cleanly
        dp = client.get(f"/devices/{lorie['id']}")
        assert dp.status_code == 200
        assert "Lorie&#39;s iPhone 17" in dp.text or "Lorie's iPhone 17" in dp.text
        assert "Raw Probe Evidence" in dp.text
