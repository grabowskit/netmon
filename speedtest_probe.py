#!/usr/bin/env python3
"""Periodic Internet bandwidth probe (Download & Upload Mbps) for netmon.

Uses only the Python standard library so netmon.sh can invoke it directly.
Defaults to macOS's built-in `networkQuality -s -c` (no Homebrew needed),
with optional support for Ookla's `speedtest` CLI (`SPEEDTEST_TOOL=ookla`).

Appends one row per run to logs/speedtest-YYYY-MM-DD.csv:
    ts,tool,down_mbps,up_mbps,ping_ms,rpm,server
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DIR = Path(__file__).resolve().parent


def read_conf(root: Path = DIR) -> dict[str, str]:
    conf: dict[str, str] = {}
    path = root / "netmon.conf"
    if not path.is_file():
        return conf
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        conf[k.strip()] = v.strip().strip('"').strip("'")
    return conf


def parse_network_quality_json(text: str) -> dict[str, Any]:
    """Parse JSON output of macOS `/usr/bin/networkQuality -s -c`."""
    data = json.loads(text)
    dl_bps = data.get("dl_throughput")
    ul_bps = data.get("ul_throughput")
    if dl_bps is None or ul_bps is None:
        raise ValueError("Missing dl_throughput or ul_throughput in networkQuality output")

    down_mbps = round(float(dl_bps) / 1_000_000.0, 2)
    up_mbps = round(float(ul_bps) / 1_000_000.0, 2)
    ping_ms = data.get("base_rtt")
    rpm = data.get("responsiveness")
    if rpm is None:
        dl_rpm = data.get("dl_responsiveness")
        ul_rpm = data.get("ul_responsiveness")
        if dl_rpm is not None and ul_rpm is not None:
            rpm = round((float(dl_rpm) + float(ul_rpm)) / 2.0, 1)
        elif dl_rpm is not None:
            rpm = dl_rpm
    return {
        "tool": "networkQuality",
        "down_mbps": down_mbps,
        "up_mbps": up_mbps,
        "ping_ms": round(float(ping_ms), 2) if ping_ms is not None else "",
        "rpm": round(float(rpm), 1) if rpm is not None else "",
        "server": str(data.get("interface_name") or "Apple"),
    }


def parse_ookla_json(text: str) -> dict[str, Any]:
    """Parse JSON output of Ookla `speedtest --format=json`."""
    data = json.loads(text)
    dl_bw = data.get("download", {}).get("bandwidth")
    ul_bw = data.get("upload", {}).get("bandwidth")
    if dl_bw is None or ul_bw is None:
        raise ValueError("Missing download/upload bandwidth in speedtest output")
    # Ookla bandwidth is bytes/sec -> multiply by 8 / 1e6 for Mbps
    down_mbps = round((float(dl_bw) * 8.0) / 1_000_000.0, 2)
    up_mbps = round((float(ul_bw) * 8.0) / 1_000_000.0, 2)
    ping_ms = data.get("ping", {}).get("latency")
    srv = data.get("server", {})
    server_name = f"{srv.get('name', '')} ({srv.get('location', '')})".strip(" ()")
    return {
        "tool": "ookla",
        "down_mbps": down_mbps,
        "up_mbps": up_mbps,
        "ping_ms": round(float(ping_ms), 2) if ping_ms is not None else "",
        "rpm": "",
        "server": server_name.replace(",", " "),
    }


def run_probe(tool_pref: str = "auto", timeout_s: int = 90) -> dict[str, Any]:
    """Execute the configured speedtest CLI and return parsed Mbps metrics."""
    pref = (tool_pref or "auto").strip().lower()
    nq = shutil.which("networkQuality") or ("/usr/bin/networkQuality" if os.path.exists("/usr/bin/networkQuality") else None)
    ookla = shutil.which("speedtest")

    if pref == "ookla" or (pref == "auto" and not nq and ookla):
        if not ookla:
            raise RuntimeError("Ookla speedtest CLI not found on PATH")
        proc = subprocess.run(
            [ookla, "--format=json", "--accept-license", "--accept-gdpr"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=True,
        )
        return parse_ookla_json(proc.stdout)

    if not nq:
        raise RuntimeError("Neither macOS networkQuality nor speedtest CLI is available")

    proc = subprocess.run(
        [nq, "-s", "-c"],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=True,
    )
    return parse_network_quality_json(proc.stdout)


def append_csv(result: dict[str, Any], root: Path = DIR, now: str | None = None) -> Path:
    logdir = root / "logs"
    logdir.mkdir(parents=True, exist_ok=True)
    ts = now or time.strftime("%Y-%m-%dT%H:%M:%S")
    day = ts[:10]
    path = logdir / f"speedtest-{day}.csv"
    is_new = not path.exists()
    with path.open("a", encoding="utf-8") as f:
        if is_new:
            f.write("ts,tool,down_mbps,up_mbps,ping_ms,rpm,server\n")
        f.write(
            f"{ts},{result['tool']},{result['down_mbps']},{result['up_mbps']},"
            f"{result['ping_ms']},{result['rpm']},{str(result['server']).replace(',', ' ')}\n"
        )
    return path


def main(root: Path = DIR) -> int:
    state_dir = root / ".state"
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / "speedtest.lock"

    # Skip if another speedtest is already running (stale lock > 5 min is ignored)
    if lock_path.exists() and (time.time() - lock_path.stat().st_mtime) < 300:
        return 0

    try:
        lock_path.write_text(str(os.getpid()), encoding="utf-8")
        conf = read_conf(root)
        tool = os.environ.get("SPEEDTEST_TOOL") or conf.get("SPEEDTEST_TOOL", "auto")
        res = run_probe(tool)
        append_csv(res, root)
        if "--json" in sys.argv:
            print(json.dumps(res))
        return 0
    except Exception as exc:
        sys.stderr.write(f"speedtest_probe error: {exc}\n")
        return 1
    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
