"""Security regression tests: CSRF same-origin enforcement, security headers, and no-redirect LAN probes."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from web.app import app
from web.scanner import _NoRedirectHandler


def test_security_headers_and_csrf_protection(tmp_path: Path, monkeypatch):
    db = tmp_path / "netmon.db"
    monkeypatch.setenv("NETMON_DIR", str(tmp_path))
    monkeypatch.setenv("NETMON_DB", str(db))

    with TestClient(app) as client:
        r = client.get("/")
        assert r.status_code == 200
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"
        assert r.headers.get("referrer-policy") == "same-origin"
        assert "frame-ancestors 'none'" in (r.headers.get("content-security-policy") or "")

        # Cross-site POST via Sec-Fetch-Site must be blocked
        r_cross = client.post(
            "/speedtest/run",
            data={"next_url": "/"},
            headers={"Sec-Fetch-Site": "cross-site"},
            follow_redirects=False,
        )
        assert r_cross.status_code == 403

        # Mismatched Origin header must be blocked
        r_origin = client.post(
            "/speedtest/run",
            data={"next_url": "/"},
            headers={"Origin": "https://evil.example", "Host": "127.0.0.1:8088"},
            follow_redirects=False,
        )
        assert r_origin.status_code == 403

        # Same-origin POST must succeed
        r_ok = client.post(
            "/speedtest/run",
            data={"next_url": "/"},
            headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver", "Host": "testserver"},
            follow_redirects=False,
        )
        assert r_ok.status_code == 303


def test_no_redirect_handler_blocks_redirects():
    handler = _NoRedirectHandler()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://example.com") is None
