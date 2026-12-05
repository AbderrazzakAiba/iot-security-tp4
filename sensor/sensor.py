"""TP4 temperature sensor (Docker simulation of the ESP32 + DHT11).

Phase 1: publishes plaintext temperature readings over MQTT. No encryption,
no signing. This is what the attacker will sniff and modify in Part A.

The real ESP32 version (Phase 5) does the same thing with a real DHT11 reading;
the message format is kept identical so the attack scripts work unchanged.

It connects, publishes and disconnects on each cycle. This mirrors a real
low-power IoT sensor (connect -> publish -> sleep) and means that once the
attacker has poisoned the sensor's ARP cache, every new connection is routed
through the man-in-the-middle, so Part A is deterministic rather than racy.
"""
import os
import ssl
import time
import json
import random
import paho.mqtt.client as mqtt

BROKER = os.environ.get("BROKER", "172.30.0.10")
PORT = int(os.environ.get("PORT", "1883"))
TOPIC = os.environ.get("TOPIC", "home/livingroom/temperature")
INTERVAL = float(os.environ.get("INTERVAL", "2"))
USE_TLS = os.environ.get("USE_TLS", "0") == "1"
CA_CERT = os.environ.get("CA_CERT", "/certs/ca.crt")
# VALIDATE=0 reproduces the insecure client that skips certificate checks.
VALIDATE = os.environ.get("VALIDATE", "1") == "1"


def tls_setup(client):
    if not USE_TLS:
        return
    client.tls_set(
        ca_certs=CA_CERT,
        cert_reqs=ssl.CERT_REQUIRED if VALIDATE else ssl.CERT_NONE,
        tls_version=ssl.PROTOCOL_TLSv1_2,
    )
    if not VALIDATE:
        client.tls_insecure_set(True)   # accept ANY cert -> still MITM-able


print(f"[sensor] publishing to {BROKER}:{PORT} topic={TOPIC} "
      f"tls={USE_TLS} validate={VALIDATE}", flush=True)

while True:
    # Normal room temperature wobbling around 21 C (like a real DHT11).
    temp = round(21.0 + random.uniform(-0.5, 0.5), 1)
    payload = json.dumps({"temp_c": temp, "unit": "C", "sensor": "livingroom"})
    try:
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1,
                             client_id="sensor-livingroom")
        tls_setup(client)
        client.connect(BROKER, PORT, keepalive=10)
        client.loop_start()
        client.publish(TOPIC, payload, qos=0)
        time.sleep(0.3)          # let the PUBLISH flush before disconnecting
        client.loop_stop()
        client.disconnect()
        print(f"[sensor] -> {payload}", flush=True)
    except Exception as e:
        print(f"[sensor] publish failed: {e}", flush=True)
    time.sleep(INTERVAL)
