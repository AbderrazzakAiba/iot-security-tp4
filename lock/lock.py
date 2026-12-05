"""TP4 smart lock + display (Docker simulation of the ESP32 + servo + LCD).

Phase 1 (vulnerable):
  - Subscribes to the command topic and opens on ANY message whose command is
    "unlock". There is no freshness check, so a captured "unlock" can be
    replayed later (Part B attack).
  - Subscribes to the temperature topic and just prints what it receives,
    so when the attacker rewrites 21 C -> 80 C in Part A, we see the lie here
    (this stands in for the LCD showing the forged value).

The real ESP32 lock (Phase 5) turns a servo instead of printing OPEN/CLOSED.
Message format is identical to the Docker version.
"""
import os
import ssl
import json
import time
import hmac
import hashlib
import paho.mqtt.client as mqtt

BROKER = os.environ.get("BROKER", "172.30.0.10")
PORT = int(os.environ.get("PORT", "1883"))
CMD_TOPIC = os.environ.get("CMD_TOPIC", "home/frontdoor/command")
TEMP_TOPIC = os.environ.get("TEMP_TOPIC", "home/livingroom/temperature")
USE_TLS = os.environ.get("USE_TLS", "0") == "1"
CA_CERT = os.environ.get("CA_CERT", "/certs/ca.crt")
VALIDATE = os.environ.get("VALIDATE", "1") == "1"

# Command authenticity + freshness (Part B defense).
SECURE_CMD = os.environ.get("SECURE_CMD", "0") == "1"
PSK_FILE = os.environ.get("PSK_FILE", "/secret/psk.key")
WINDOW = int(os.environ.get("WINDOW", "30"))     # accepted timestamp skew (s)
_psk = open(PSK_FILE, "rb").read().strip() if SECURE_CMD else b""
_last_counter = 0                                # highest counter accepted
_seen_nonces = set()                             # nonces already used


def command_is_fresh_and_authentic(data):
    """Return (ok, reason). Checks HMAC, then counter, timestamp and nonce."""
    global _last_counter
    try:
        cmd = data["cmd"]
        counter = int(data["counter"])
        ts = int(data["ts"])
        nonce = data["nonce"]
        tag = data["hmac"]
    except (KeyError, TypeError, ValueError):
        return False, "malformed (missing signed fields)"

    canonical = f"{cmd}|{counter}|{ts}|{nonce}".encode()
    expected = hmac.new(_psk, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(tag)):
        return False, "bad HMAC (forged or key mismatch)"
    if abs(time.time() - ts) > WINDOW:
        return False, f"stale timestamp (outside +/-{WINDOW}s window)"
    if nonce in _seen_nonces:
        return False, "replayed nonce (already used)"
    if counter <= _last_counter:
        return False, f"old/reordered counter {counter} <= {_last_counter}"
    # accept and remember
    _last_counter = counter
    _seen_nonces.add(nonce)
    return True, "ok"


def on_connect(client, userdata, flags, rc):
    client.subscribe(CMD_TOPIC)
    client.subscribe(TEMP_TOPIC)
    print(f"[lock] connected rc={rc}, listening on {CMD_TOPIC} and {TEMP_TOPIC}",
          flush=True)


def on_message(client, userdata, msg):
    if msg.topic == TEMP_TOPIC:
        try:
            data = json.loads(msg.payload.decode())
            t = data.get("temp_c")
        except Exception:
            t = msg.payload.decode(errors="replace")
        print(f"[lock][LCD] temperature display shows: {t} C", flush=True)
        return

    if msg.topic == CMD_TOPIC:
        raw = msg.payload.decode(errors="replace")
        print(f"[lock] command received: {raw}", flush=True)
        try:
            data = json.loads(raw)
            cmd = data.get("cmd")
        except Exception:
            data, cmd = {}, raw.strip()

        if SECURE_CMD:
            ok, reason = command_is_fresh_and_authentic(data)
            if not ok:
                print(f"[lock] command REJECTED: {reason}", flush=True)
                return
            print("[lock] command verified (authentic + fresh)", flush=True)

        # In vulnerable mode (SECURE_CMD=0) we reach here for any "unlock".
        if cmd == "unlock":
            print("[lock][SERVO] >>> DOOR OPEN (servo -> 90 deg, LED green) <<<",
                  flush=True)
        elif cmd == "lock":
            print("[lock][SERVO] --- door closed (servo -> 0 deg, LED red) ---",
                  flush=True)


client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1, client_id="frontdoor-lock")
client.on_connect = on_connect
client.on_message = on_message
if USE_TLS:
    client.tls_set(
        ca_certs=CA_CERT,
        cert_reqs=ssl.CERT_REQUIRED if VALIDATE else ssl.CERT_NONE,
        tls_version=ssl.PROTOCOL_TLSv1_2,
    )
    if not VALIDATE:
        client.tls_insecure_set(True)
print(f"[lock] starting tls={USE_TLS} validate={VALIDATE} -> {BROKER}:{PORT}",
      flush=True)
client.connect(BROKER, PORT, keepalive=60)
client.loop_forever()
