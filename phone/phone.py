"""TP4 phone app (Docker simulation of the mobile app that controls the lock).

Run it on demand to send one command:
    docker compose exec phone python phone.py unlock
    docker compose exec phone python phone.py lock

Two modes:
  - Plain  (SIGN=0): sends {"cmd": "unlock"} with no freshness -> replayable.
  - Signed (SIGN=1): adds a monotonic counter, a timestamp, a random nonce and
    an HMAC-SHA256 over all of them, keyed with the pre-shared key the lock also
    holds. This is what makes a captured command non-replayable (Part B defense;
    same freshness idea as the nonce in Session 6's challenge-response).
"""
import os
import ssl
import sys
import json
import time
import hmac
import hashlib
import secrets
import paho.mqtt.client as mqtt

BROKER = os.environ.get("BROKER", "172.30.0.10")
PORT = int(os.environ.get("PORT", "1883"))
CMD_TOPIC = os.environ.get("CMD_TOPIC", "home/frontdoor/command")
USE_TLS = os.environ.get("USE_TLS", "0") == "1"
CA_CERT = os.environ.get("CA_CERT", "/certs/ca.crt")
VALIDATE = os.environ.get("VALIDATE", "1") == "1"
SIGN = os.environ.get("SIGN", "0") == "1"
PSK_FILE = os.environ.get("PSK_FILE", "/secret/psk.key")
COUNTER_FILE = os.environ.get("COUNTER_FILE", "/state/counter")

cmd = sys.argv[1] if len(sys.argv) > 1 else "unlock"


def signed_payload(command):
    """Build cmd + counter + ts + nonce, then HMAC the canonical string.

    Optional env overrides let us build test vectors for the lock's checks:
      COUNTER_OVERRIDE  - force an old counter (reordering / out-of-order test)
      TS_OVERRIDE       - force a stale timestamp (delayed-delivery test)
      BREAK_HMAC=1      - corrupt the tag (forgery test)
    An override never advances the persisted counter.
    """
    psk = open(PSK_FILE, "rb").read().strip()
    override_counter = os.environ.get("COUNTER_OVERRIDE")
    if override_counter is not None:
        counter = int(override_counter)
    else:
        counter = int(open(COUNTER_FILE).read().strip()) + 1
        with open(COUNTER_FILE, "w") as f:
            f.write(str(counter))
    ts = int(os.environ.get("TS_OVERRIDE", int(time.time())))
    nonce = secrets.token_hex(8)
    canonical = f"{command}|{counter}|{ts}|{nonce}".encode()
    tag = hmac.new(psk, canonical, hashlib.sha256).hexdigest()
    if os.environ.get("BREAK_HMAC") == "1":
        tag = ("0" * len(tag))          # invalid tag -> authenticity fails
    return json.dumps({"cmd": command, "counter": counter, "ts": ts,
                       "nonce": nonce, "hmac": tag})


payload = signed_payload(cmd) if SIGN else json.dumps({"cmd": cmd})

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1, client_id="owner-phone")
if USE_TLS:
    client.tls_set(
        ca_certs=CA_CERT,
        cert_reqs=ssl.CERT_REQUIRED if VALIDATE else ssl.CERT_NONE,
        tls_version=ssl.PROTOCOL_TLSv1_2,
    )
    if not VALIDATE:
        client.tls_insecure_set(True)
client.connect(BROKER, PORT, keepalive=60)
client.publish(CMD_TOPIC, payload)
client.loop()
client.disconnect()
print(f"[phone] sent -> {CMD_TOPIC}: {payload}", flush=True)
