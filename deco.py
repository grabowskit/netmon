#!/usr/bin/env python3
"""deco.py: read the Deco mesh's node list and client list from the main Deco.

Uses the same local web API as the Deco's own web page (no cloud). TP-Link
does not document it, so a firmware update can break it. No Python packages
are needed: RSA is done with plain integers and AES with the openssl CLI.

    python3 deco.py            # print nodes and the clients on each
    python3 deco.py --json     # raw JSON, for scripts
    python3 deco.py --log      # print the main Deco's system log
    python3 deco.py --poll     # what netmon runs: log clients and Wi-Fi health

--poll writes, under logs/:
    deco-clients-<date>.csv  which node and band each client is on
    deco-wifi-<date>.csv     per radio: Wi-Fi handshakes started / finished,
                             disconnects, and the clients stuck retrying
and adds events to events.log:
    DECO_RADIO_STUCK         a radio started many handshakes and finished none
    DECO_CLIENT_MOVED / DECO_CLIENT_LEFT / DECO_CLIENT_JOINED
The Deco keeps only a few minutes of log, so poll every few minutes.

Settings come from netmon.conf:
    DECO_HOST="192.168.1.1"    # main Deco (defaults to the default gateway)
    DECO_PASSWORD="..."        # the Deco owner/admin password
    DECO_STUCK_MIN=10          # handshakes started with none finished = stuck
"""

import base64
import hashlib
import http.cookiejar
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

DIR = os.path.dirname(os.path.abspath(__file__))


def read_conf():
    conf = {}
    path = os.path.join(DIR, "netmon.conf")
    if os.path.exists(path):
        for line in open(path):
            m = re.match(r'^\s*([A-Z_]+)=(?:"(.*)"|\'(.*)\'|(\S*))\s*$', line)
            if m:
                conf[m.group(1)] = next(g for g in m.groups()[1:] if g is not None)
    return conf


def default_gateway():
    out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True).stdout
    m = re.search(r"gateway:\s*(\S+)", out)
    return m.group(1) if m else None


def rsa_encrypt(n_hex, e_hex, data: bytes) -> str:
    """PKCS#1 v1.5 encryption, chunked to the key size, hex output."""
    n, e = int(n_hex, 16), int(e_hex, 16)
    k = (n.bit_length() + 7) // 8
    out = ""
    for i in range(0, len(data), k - 11):
        chunk = data[i:i + k - 11]
        ps = bytes(random.randint(1, 255) for _ in range(k - 3 - len(chunk)))
        m = int.from_bytes(b"\x00\x02" + ps + b"\x00" + chunk, "big")
        out += format(pow(m, e, n), "0%dx" % (2 * k))
    return out


def aes(mode, key: str, iv: str, data: bytes) -> bytes:
    args = ["openssl", "enc", "-aes-128-cbc", "-K", key.encode().hex(), "-iv", iv.encode().hex()]
    if mode == "d":
        args.append("-d")
    r = subprocess.run(args, input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("openssl failed: " + r.stderr.decode(errors="ignore").strip())
    return r.stdout


class Deco:
    def __init__(self, host, password):
        self.base = "http://%s/cgi-bin/luci/" % host
        self.password = password
        self.key = "".join(random.choice("0123456789") for _ in range(16))
        self.iv = "".join(random.choice("0123456789") for _ in range(16))
        self.hash = hashlib.md5(("admin" + password).encode()).hexdigest()
        self.stok = ""
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def _post(self, path, body, ctype="application/x-www-form-urlencoded"):
        # The web UI sends encrypted calls form-encoded but labelled as JSON,
        # and the Deco routes them by that label, so copy it exactly.
        req = urllib.request.Request(
            self.base + ";stok=%s/%s" % (self.stok, path), data=body.encode(),
            headers={"Content-Type": ctype})
        with self.opener.open(req, timeout=10) as r:
            return json.loads(r.read().decode())

    def _plain(self, path):
        res = self._post(path, "operation=read")
        if res.get("error_code") != 0:
            raise RuntimeError("%s: error %s" % (path, res.get("error_code")))
        return res["result"]

    def _secure(self, path, payload, login=False):
        data = base64.b64encode(aes("e", self.key, self.iv, json.dumps(payload).encode())).decode()
        s = "h=%s&s=%d" % (self.hash, self.seq + len(data))
        if login:
            s = "k=%s&i=%s&" % (self.key, self.iv) + s
        sign = rsa_encrypt(self.sign_n, self.sign_e, s.encode())
        res = self._post(path, "sign=%s&data=%s" % (sign, urllib.parse.quote(data, safe="")),
                         "application/json")
        if "data" not in res:
            raise RuntimeError("%s: unexpected reply %s" % (path, res))
        out = json.loads(aes("d", self.key, self.iv, base64.b64decode(res["data"])).decode())
        if out.get("error_code") not in (0, "0"):
            raise RuntimeError("%s: error %s %s" % (path, out.get("error_code"), {k: v for k, v in out.items() if k != "error_code"}))
        return out.get("result", {})

    def login(self):
        pwd_n, pwd_e = self._plain("login?form=keys")["password"]
        auth = self._plain("login?form=auth")
        self.sign_n, self.sign_e = auth["key"]
        self.seq = int(auth["seq"])
        enc_pwd = rsa_encrypt(pwd_n, pwd_e, self.password.encode())
        res = self._secure("login?form=login",
                           {"params": {"password": enc_pwd}, "operation": "login"}, login=True)
        self.stok = res["stok"]

    def logout(self):
        try:
            self._secure("admin/system?form=logout", {"operation": "logout"})
        except Exception:
            pass

    def nodes(self):
        return self._secure("admin/device?form=device_list", {"operation": "read"}).get("device_list", [])

    def clients(self, node_mac="default"):
        return self._secure("admin/client?form=client_list",
                            {"operation": "read", "params": {"device_mac": node_mac}}).get("client_list", [])

    def syslog(self):
        """The main Deco's system log, as text. The Deco keeps a short ring buffer."""
        self._secure("admin/log_export?form=feedback_log", {"operation": "build", "params": {"level": 8}})
        req = urllib.request.Request(self.base + ";stok=%s/admin/log_export?form=save_log" % self.stok,
                                     data=b"operation=save",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        with self.opener.open(req, timeout=30) as r:
            return r.read().decode(errors="replace")


def b64name(v):
    try:
        return base64.b64decode(v).decode()
    except Exception:
        return v or ""


def node_name(n):
    return (b64name(n.get("custom_nickname") or n.get("nickname") or "") or n.get("mac", "")).strip()


def snapshot(d):
    """[(node_name, client)] for every client, attributed to the node it is on."""
    out = []
    for n in d.nodes():
        for c in d.clients(n["mac"]):
            out.append((node_name(n), c))
    return out


LOG_TS = re.compile(r"^\w{3} (\w{3}) +(\d+) (\d\d:\d\d:\d\d) (\d{4}) ")
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def log_time(line):
    m = LOG_TS.match(line)
    if not m:
        return None
    return "%s-%02d-%02dT%s" % (m.group(4), MONTHS.get(m.group(1), 0), int(m.group(2)), m.group(3))


def wifi_health(lines):
    """Per radio: handshakes started (msg 1/4), finished (msg 3/4 sent), disconnects,
    and clients that started handshakes but never finished one."""
    radios = {}
    hs = re.compile(r"hostapd: (ath\d+): STA ([0-9a-f:]{17}) (.*)")
    for line in lines:
        m = hs.search(line)
        if not m:
            continue
        radio, mac, msg = m.groups()
        r = radios.setdefault(radio, {"started": 0, "finished": 0, "disassoc": 0, "per": {}})
        p = r["per"].setdefault(mac, [0, 0])
        if "1/4 msg of 4-Way Handshake" in msg:
            r["started"] += 1; p[0] += 1
        elif "3/4 msg of 4-Way Handshake" in msg:
            r["finished"] += 1; p[1] += 1
        elif "disassociated" in msg or "deauthenticated" in msg:
            r["disassoc"] += 1
    for r in radios.values():
        r["stuck"] = sorted(mac for mac, (st, fin) in r["per"].items() if st >= 3 and fin == 0)
    return radios


def poll(conf, d):
    logdir = os.path.join(DIR, "logs")
    state = os.path.join(DIR, ".state")
    os.makedirs(logdir, exist_ok=True); os.makedirs(state, exist_ok=True)
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    day = time.strftime("%Y-%m-%d")
    events = open(os.path.join(logdir, "events.log"), "a")

    def event(msg):
        events.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))

    # 1. Clients: which node and band each is on, and who moved, left or joined.
    snap = snapshot(d)
    path = os.path.join(logdir, "deco-clients-%s.csv" % day)
    new = not os.path.exists(path)
    with open(path, "a") as f:
        if new:
            f.write("ts,node,name,mac,ip,band\n")
        for node, c in snap:
            f.write("%s,%s,%s,%s,%s,%s\n" % (now, node, b64name(c.get("name", "")).replace(",", " "),
                                              c.get("mac", ""), c.get("ip", ""), c.get("connection_type", "")))
    cur = {c.get("mac", ""): (node, c.get("connection_type", ""), b64name(c.get("name", ""))) for node, c in snap}
    prev_path = os.path.join(state, "deco_clients.json")
    if os.path.exists(prev_path):
        prev = json.load(open(prev_path))
        for mac, (node, band, name) in cur.items():
            if mac not in prev:
                event("DECO_CLIENT_JOINED %s %s on %s %s" % (name, mac, node, band))
            elif prev[mac][0] != node:
                event("DECO_CLIENT_MOVED %s %s %s -> %s (%s)" % (name, mac, prev[mac][0], node, band))
        for mac, (node, band, name) in prev.items():
            if mac not in cur:
                event("DECO_CLIENT_LEFT %s %s (was on %s %s)" % (name, mac, node, band))
    json.dump(cur, open(prev_path, "w"))

    # 2. Wi-Fi health from the main Deco's log, counting only lines not seen before.
    text = d.syslog()
    last_path = os.path.join(state, "deco_log_last")
    last = open(last_path).read().strip() if os.path.exists(last_path) else ""
    lines, newest = [], last
    for line in text.splitlines():
        t = log_time(line)
        if t and t > last:
            lines.append(line)
            newest = max(newest, t)
    open(last_path, "w").write(newest)
    first = log_time(text.splitlines()[0]) if text else ""
    if last and first and first > last:
        event("DECO_LOG_GAP log starts at %s, last read %s: poll more often" % (first, last))

    stuck_min = int(conf.get("DECO_STUCK_MIN", "10") or 10)
    path = os.path.join(logdir, "deco-wifi-%s.csv" % day)
    new = not os.path.exists(path)
    stuck_flag = os.path.join(state, "deco_stuck")
    was = set(open(stuck_flag).read().split()) if os.path.exists(stuck_flag) else set()
    # A radio is stuck after many started handshakes with none finished, and
    # stays stuck until one finishes. Too few log lines leave it unchanged.
    stuck_now = set(was)
    health = wifi_health(lines)
    with open(path, "a") as f:
        if new:
            f.write("ts,since,radio,handshakes_started,handshakes_finished,disconnects,stuck_clients\n")
        for radio, r in sorted(health.items()):
            f.write("%s,%s,%s,%d,%d,%d,%s\n" % (now, last, radio, r["started"], r["finished"],
                                                  r["disassoc"], ";".join(r["stuck"])))
            if r["started"] >= stuck_min and r["finished"] == 0:
                stuck_now.add(radio)
            elif r["finished"] > 0:
                stuck_now.discard(radio)
    names = {mac.lower().replace("-", ":"): v[2] for mac, v in cur.items()}
    for radio in sorted(stuck_now - was):
        r = health[radio]
        who = ", ".join("%s%s" % (m, " (%s)" % names[m] if m in names else "") for m in r["stuck"])
        event("DECO_RADIO_STUCK main Deco %s: %d handshakes started, 0 finished since %s; stuck: %s"
              % (radio, r["started"], last or "log start", who or "none"))
        with open(os.path.join(DIR, "incidents", time.strftime("%Y%m%d-%H%M%S") + "-deco-log.txt"), "w") as f:
            f.write(text)
    for radio in sorted(was - stuck_now):
        event("DECO_RADIO_OK main Deco %s is finishing handshakes again" % radio)
    open(stuck_flag, "w").write(" ".join(sorted(stuck_now)))
    events.close()


def main():
    conf = read_conf()
    pw = conf.get("DECO_PASSWORD", "")
    if not pw:
        sys.exit("Set DECO_PASSWORD in netmon.conf")
    host = conf.get("DECO_HOST") or default_gateway()
    d = Deco(host, pw)
    d.login()
    try:
        if "--poll" in sys.argv:
            poll(conf, d)
            return
        if "--log" in sys.argv:
            sys.stdout.write(d.syslog())
            return
        nodes, snap = d.nodes(), snapshot(d)
    finally:
        d.logout()

    if "--json" in sys.argv:
        print(json.dumps({"nodes": nodes, "clients": [dict(c, node=n) for n, c in snap]}, indent=1))
        return

    print("== Deco nodes")
    for n in nodes:
        print("%-12s %-15s %-6s inet=%-7s backhaul=%s firmware=%s" % (
            node_name(n), n.get("device_ip", ""), n.get("role", ""), n.get("inet_status", ""),
            ",".join(n.get("connection_type", []) or ["-"]), n.get("software_ver", "")))
    print()
    print("== Clients (%d)" % len(snap))
    for node, c in sorted(snap, key=lambda x: (x[0], str(x[1].get("connection_type", "")))):
        print("%-10s %-30s %-15s %-17s %s" % (node, b64name(c.get("name", ""))[:30], c.get("ip", ""),
                                               c.get("mac", ""), c.get("connection_type", "")))


if __name__ == "__main__":
    main()
