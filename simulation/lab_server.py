"""TP4 live lab control server.

A tiny localhost-only web server that lets the control panel (control.html)
run the REAL Docker/Python lab steps and stream their output back to the page.
No third-party packages: Python standard library only.

Run it from the TP4 folder (or anywhere):
    python simulation/lab_server.py
then open http://127.0.0.1:8777

Security: binds to 127.0.0.1 only, and runs ONLY the fixed, whitelisted actions
below — never an arbitrary command from the page.
"""
import os
import sys
import time
import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
TP4 = os.path.dirname(HERE)                 # the TP4 project root
SC = os.path.join(TP4, "side_channel")
PORT = 8777

DC = ["docker", "compose"]
SECURE = DC + ["-f", "docker-compose.yml", "-f", "docker-compose.secure.yml"]
INSECURE = SECURE + ["-f", "docker-compose.insecure-client.yml"]
SECURECMD = DC + ["-f", "docker-compose.yml", "-f", "docker-compose.securecmd.yml"]


def run(cwd, argv):
    """Run one command, yielding its output lines live."""
    yield "$ " + " ".join(argv) + "\n"
    try:
        p = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, bufsize=1)
    except FileNotFoundError as e:
        yield f"[error] {e}\n"
        return
    for line in p.stdout:
        yield line
    p.wait()
    yield f"[exit {p.returncode}]\n"


# ---- composite demos (orchestrated server-side) -------------------------
def partB_vuln():
    yield "=== Part B (vulnerable) : capture → replay ===\n"
    yield from run(TP4, DC + ["up", "-d"])
    cap = subprocess.Popen(DC + ["exec", "-T", "attacker", "bash",
                                 "/attacker/partB.sh", "capture"],
                           cwd=TP4, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
    time.sleep(1.5)
    yield from run(TP4, DC + ["exec", "-T", "phone", "python", "phone.py", "unlock"])
    try:
        out, _ = cap.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        cap.kill(); out = "(capture timed out)\n"
    yield "[capture] " + (out or "")
    yield from run(TP4, DC + ["exec", "-T", "attacker", "bash",
                              "/attacker/partB.sh", "replay"])
    time.sleep(1)
    yield "--- lock reaction ---\n"
    yield from run(TP4, DC + ["logs", "--tail", "4", "lock"])


def partB_defense():
    yield "=== Part B (defended) : signed + fresh ===\n"
    with open(os.path.join(TP4, "shared", "state", "counter"), "w") as f:
        f.write("0")
    yield from run(TP4, SECURECMD + ["up", "-d", "--build"])
    time.sleep(3)
    cap = subprocess.Popen(DC + ["exec", "-T", "attacker", "bash",
                                 "/attacker/partB.sh", "capture"],
                           cwd=TP4, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
    time.sleep(1.5)
    yield from run(TP4, DC + ["exec", "-T", "phone", "python", "phone.py", "unlock"])
    try:
        out, _ = cap.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        cap.kill(); out = "(capture timed out)\n"
    yield "[capture] " + (out or "")
    yield from run(TP4, DC + ["exec", "-T", "attacker", "bash",
                              "/attacker/partB.sh", "replay"])
    time.sleep(1)
    yield "--- lock decision (expect: REJECTED replayed nonce) ---\n"
    yield from run(TP4, DC + ["logs", "--tail", "4", "lock"])


def partA(mode):
    def gen():
        yield from run(TP4, DC + ["exec", "-T", "attacker", "bash",
                                  "/attacker/partA.sh", mode])
        time.sleep(1)
        yield "--- lock LCD (last readings) ---\n"
        yield from run(TP4, DC + ["logs", "--tail", "8", "lock"])
    return gen


ACTIONS = {
    "system_up":    lambda: run(TP4, DC + ["up", "-d", "--build"]),
    "status":       lambda: run(TP4, DC + ["ps"]),
    "lock_logs":    lambda: run(TP4, DC + ["logs", "--tail", "12", "lock"]),
    "plain_up":     lambda: run(TP4, DC + ["up", "-d"]),

    "a_sniff":      partA("sniff"),
    "a_modify":     partA("modify"),
    "tls_up":       lambda: run(TP4, SECURE + ["up", "-d", "--build"]),
    "a_tlsmitm":    partA("tls-mitm"),
    "insecure_up":  lambda: run(TP4, INSECURE + ["up", "-d", "sensor"]),

    "b_vuln":       partB_vuln,
    "b_defense":    partB_defense,

    "c_timing":     lambda: run(SC, [sys.executable, "timing_attack.py"]),
    "c_cpa":        (lambda: (yield_from_cpa())),

    "reset":        lambda: run(TP4, DC + ["up", "-d", "--build"]),
    "down":         lambda: run(TP4, DC + ["down"]),
}


def yield_from_cpa():
    yield from run(SC, [sys.executable, "gen_traces.py"])
    yield from run(SC, [sys.executable, "cpa.py"])


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"      # close connection = end of stream

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html", "/control.html"):
            return self._serve_file("control.html", "text/html; charset=utf-8")
        if u.path == "/api/run":
            return self._run(parse_qs(u.query).get("action", [""])[0])
        self.send_error(404)

    def _serve_file(self, name, ctype):
        try:
            with open(os.path.join(HERE, name), "rb") as f:
                body = f.read()
        except OSError:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _run(self, action):
        gen = ACTIONS.get(action)
        if not gen:
            self.send_response(400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"unknown action\n")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        try:
            for chunk in gen():
                self.wfile.write(chunk.encode("utf-8", "replace"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass


if __name__ == "__main__":
    print(f"TP4 lab control on http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    print(f"project root: {TP4}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
