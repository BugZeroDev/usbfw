#!/usr/bin/env python3

# Copyright (c) 2026 [Md. Abir Hossain Noyon]
# All Rights Reserved.
"""
usbfw-ui - local web dashboard for the BadUSB & Peripheral Hardware Firewall.

A thin HTTP layer over the `usbfw` CLI. All decisions stay in the Bash engine;
this server only (1) authenticates the operator, (2) validates arguments and
(3) shells out to `usbfw` WITHOUT a shell (argv list), then returns JSON.

Because it runs as root and can authorize USB devices, it is deliberately strict:
  * binds to 127.0.0.1 only (no remote access, no TLS needed)
  * every /api/* call needs `Authorization: Bearer <token>` (constant-time compare)
  * Host header must be loopback:port  -> defeats DNS-rebinding
  * Origin header, when present, must match -> defeats cross-site requests
  * POST bodies must be application/json, <= 4 KiB
  * every argument is matched against a strict regex / allow-list
  * static files come from a fixed allow-list (no path traversal possible)
  * strict CSP: no inline script, no external resources

Standard library only (Python >= 3.8).
"""
import argparse
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

HERE = Path(__file__).resolve().parent
ETC = Path(os.environ.get("USBFW_ETC", "/etc/usbfw"))
LOG_FILE = Path(os.environ.get("USBFW_LOG", "/var/log/usbfw.log"))
TOKEN_FILE = Path(os.environ.get("USBFW_UI_TOKEN_FILE", str(ETC / "ui.token")))


def find_cli():
    cands = [os.environ.get("USBFW_BIN", ""), "/usr/local/sbin/usbfw", str(HERE.parent / "bin" / "usbfw")]
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    sys.exit("usbfw-ui: cannot find the usbfw CLI (set USBFW_BIN)")


CLI = find_cli()

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}

BUSID_RE = re.compile(r"^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3})*$")
DEVNAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
LOG_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \[([A-Z]+)\] (.*)$")
YESNO, ALLOWBLOCK = ("yes", "no"), ("allow", "block")
CONFIG_VALUES = {
    "MODE": ("enforce", "audit"),
    "HID_POLICY": ALLOWBLOCK, "NET_POLICY": ALLOWBLOCK, "OTHER_POLICY": ALLOWBLOCK,
    "ALLOW_HUBS": YESNO, "TRUST_INTERNAL": YESNO, "NOTIFY": YESNO, "MOUNT_READONLY": YESNO,
}
MAX_BODY = 4096


def load_token():
    try:
        t = TOKEN_FILE.read_text().strip()
        if len(t) >= 32:
            return t
    except OSError:
        pass
    t = secrets.token_hex(24)
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(t + "\n")
    return t


def conf_port(default=8731):
    try:
        for line in (ETC / "usbfw.conf").read_text().splitlines():
            m = re.match(r"^UI_PORT=(\d{2,5})\s*$", line.strip())
            if m:
                return int(m.group(1))
    except OSError:
        pass
    return default


def run_cli(*args, timeout=25):
    """Run `usbfw <args>` (argv list, never a shell). Returns (returncode, text)."""
    try:
        p = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "usbfw timed out"
    return p.returncode, (p.stdout + p.stderr).strip()


def tail_log(n):
    """Last n parsed lines of the usbfw log (reads at most the final 256 KiB)."""
    try:
        with open(LOG_FILE, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 262144))
            data = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    for line in data.splitlines()[-n:]:
        m = LOG_RE.match(line)
        out.append({"ts": m.group(1), "level": m.group(2), "msg": m.group(3)} if m
                   else {"ts": "", "level": "INFO", "msg": line[:300]})
    return out


class ApiError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status, self.msg = status, msg


def need(body, key, rx=None):
    v = body.get(key)
    if not isinstance(v, str) or (rx is not None and not rx.match(v)):
        raise ApiError(400, f"invalid or missing '{key}'")
    return v


def action_result(rc, out):
    return {"ok": rc == 0, "message": out}


# ---------------------------------------------------------------------------
# POST routes: path -> function(body) -> dict
# ---------------------------------------------------------------------------
def r_allow(b):
    busid = need(b, "busid", BUSID_RE)
    args = ["allow", busid]
    if b.get("permanent") is True:
        args.append("-p")
    if b.get("force") is True:
        args.append("-y")
    return action_result(*run_cli(*args))


def r_block(b):
    return action_result(*run_cli("block", need(b, "busid", BUSID_RE)))


def r_wl_add(b):
    return action_result(*run_cli("whitelist", "add", need(b, "busid", BUSID_RE)))


def r_wl_remove(b):
    n = b.get("n")
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 9999:
        raise ApiError(400, "invalid 'n'")
    return action_result(*run_cli("whitelist", "remove", str(n)))


def r_wl_current(_b):
    return action_result(*run_cli("whitelist", "current"))


def r_lockdown(b):
    st = b.get("state")
    if st not in ("on", "off"):
        raise ApiError(400, "state must be 'on' or 'off'")
    return action_result(*run_cli("lockdown", st))


def r_scan(_b):
    return action_result(*run_cli("scan"))


def r_panic(_b):
    return action_result(*run_cli("panic"))


def r_eject(b):
    return action_result(*run_cli("eject", need(b, "dev", DEVNAME_RE)))


def r_config(b):
    key, val = b.get("key"), b.get("value")
    if key not in CONFIG_VALUES or val not in CONFIG_VALUES[key]:
        raise ApiError(400, "unsupported setting or value")
    rc, out = run_cli("config", "set", key, val)
    if rc == 0 and key == "MODE":          # apply the new mode to what is attached right now
        rc2, out2 = run_cli("scan")
        out = f"{out}\n{out2}"
        rc = rc2
    return action_result(rc, out)


ROUTES = {
    "/api/allow": r_allow, "/api/block": r_block,
    "/api/whitelist/add": r_wl_add, "/api/whitelist/remove": r_wl_remove,
    "/api/whitelist/current": r_wl_current,
    "/api/lockdown": r_lockdown, "/api/scan": r_scan, "/api/panic": r_panic,
    "/api/eject": r_eject, "/api/config": r_config,
}


class Handler(BaseHTTPRequestHandler):
    server_version = "usbfw-ui"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # ---- plumbing -------------------------------------------------------
    def log_message(self, fmt, *a):          # goes to the journal; keep it terse
        sys.stderr.write("usbfw-ui: %s %s\n" % (self.address_string(), fmt % a))

    def _send(self, status, body=b"", ctype="application/json", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj).encode())

    def _error(self, status, msg):
        self._json(status, {"ok": False, "error": msg})

    def _host_ok(self):
        host = (self.headers.get("Host") or "").lower()
        port = self.server.server_address[1]
        return host in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}")

    def _origin_ok(self):
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        host = self.headers.get("Host", "")
        return origin in (f"http://{host}",)

    def _authed(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Bearer "):
            return False
        ok = hmac.compare_digest(h[7:].strip().encode(), self.server.token.encode())
        if not ok:
            time.sleep(0.5)                    # slow down brute force
        return ok

    def _guard(self):
        """Common checks; returns True if the request may proceed."""
        if not self._host_ok():
            self._error(403, "bad Host header")
            return False
        if not self._origin_ok():
            self._error(403, "cross-origin request refused")
            return False
        return True

    # ---- GET --------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._guard():
            return
        url = urlparse(self.path)
        path = url.path

        if path in STATIC:
            fname, ctype = STATIC[path]
            try:
                data = (HERE / fname).read_bytes()
            except OSError:
                return self._error(404, "not found")
            return self._send(200, data, ctype)

        if path.startswith("/api/"):
            if not self._authed():
                return self._error(401, "missing or invalid token")
            if path == "/api/state":
                rc, out = run_cli("state", "--json")
                if rc != 0:
                    return self._error(500, out[:500] or "usbfw failed")
                try:
                    return self._json(200, json.loads(out))
                except ValueError:
                    return self._error(500, "usbfw returned invalid JSON")
            if path == "/api/log":
                q = parse_qs(url.query)
                try:
                    n = max(1, min(1000, int(q.get("n", ["200"])[0])))
                except ValueError:
                    n = 200
                return self._json(200, {"lines": tail_log(n)})
            return self._error(404, "unknown endpoint")
        return self._error(404, "not found")

    # ---- POST -------------------------------------------------------------
    def do_POST(self):
        if not self._guard():
            return
        path = urlparse(self.path).path
        if path not in ROUTES:
            return self._error(404, "unknown endpoint")
        if not self._authed():
            return self._error(401, "missing or invalid token")
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            return self._error(415, "Content-Type must be application/json")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._error(400, "bad Content-Length")
        if length < 0 or length > MAX_BODY:
            return self._error(413, "body too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._error(400, "invalid JSON")
        try:
            result = ROUTES[path](body)
        except ApiError as e:
            return self._error(e.status, e.msg)
        self._json(200, result)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ap = argparse.ArgumentParser(description="usbfw local web dashboard")
    ap.add_argument("--port", type=int, default=int(os.environ.get("USBFW_UI_PORT", 0)) or conf_port())
    ap.add_argument("--bind", default="127.0.0.1", help="loopback only; anything else is refused")
    a = ap.parse_args()
    if a.bind not in ("127.0.0.1", "localhost"):
        sys.exit("usbfw-ui: refusing to bind to a non-loopback address (it controls USB authorization as root)")
    srv = Server(("127.0.0.1", a.port), Handler)
    srv.token = load_token()
    print(f"usbfw-ui listening on http://127.0.0.1:{srv.server_address[1]}/  (token file: {TOKEN_FILE})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
