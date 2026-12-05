# Part A — Man-in-the-Middle: results

All steps run on the isolated Docker network `172.30.0.0/24` (`internal: true`,
no internet). Attacker = `172.30.0.20`, sensor = `.11`, broker = `.10`, lock = `.12`.

## What was done

| Step | Action | Tool / script | Evidence |
|------|--------|---------------|----------|
| 1 Sniff | Read plaintext MQTT temperatures in transit | `mitm_proxy.py` (sniff) + `tcpdump` | `captures/partA_sniff.pcap` — 13 plaintext `temp_c` hits |
| 2 ARP spoof | Poison sensor & broker ARP caches so attacker is in the middle | `arp_spoof.py` (Scapy) | proxy logs `intercepted connection from 172.30.0.11` |
| 3 Modify | Rewrite temperature `~21 C` → `80 C` in transit | `mitm_proxy.py` (MODIFY=1) | lock LCD showed `80.0 C`; `captures/partA_modify.pcap` |
| 4 Defense | Enable TLS on broker + client verifies our CA | `mosquitto-tls.conf`, `broker/certs/` | see below |
| 4b | Show a non-validating client stays vulnerable | `docker-compose.insecure-client.yml` | see below |

## How to reproduce

```powershell
cd D:\securityTP\TP4

# --- vulnerable baseline ---
docker compose up -d --build
docker compose exec attacker bash /attacker/partA.sh sniff     # read plaintext
docker compose exec attacker bash /attacker/partA.sh modify    # 21C -> 80C
#   watch:  docker compose logs -f lock      (LCD shows 80.0 C)

# --- defense: TLS ---
docker compose -f docker-compose.yml -f docker-compose.secure.yml up -d --build
docker compose exec attacker bash /attacker/partA.sh tls-passthrough  # ciphertext only
docker compose exec attacker bash /attacker/partA.sh tls-mitm         # rogue cert REJECTED

# --- 4b: client that skips validation is still MITM-able ---
docker compose -f docker-compose.yml -f docker-compose.secure.yml \
               -f docker-compose.insecure-client.yml up -d sensor
docker compose exec attacker bash /attacker/partA.sh tls-mitm         # TAMPER succeeds
```

## Before / after

| Condition | Attacker can read? | Attacker can modify? | Evidence |
|-----------|--------------------|-----------------------|----------|
| Plaintext MQTT (1883) | **Yes** | **Yes** (lock showed 80 C) | `partA_sniff.pcap` 13 hits, `partA_modify.pcap` |
| TLS, client validates CA | No (ciphertext) | No | `partA_tls-passthrough.pcap`: **0** plaintext `temp_c` hits |
| TLS, rogue-cert MITM, client validates | — handshake blocked | — | `TLSV1_ALERT_UNKNOWN_CA` (attacker) / `CERTIFICATE_VERIFY_FAILED` (sensor) |
| TLS, client skips validation (VALIDATE=0) | **Yes** | **Yes** (lock showed 80 C over TLS) | `partA_tls-mitm.pcap`, proxy `TAMPER` lines |

## Security discussion

- Plaintext MQTT offers neither confidentiality nor integrity; ARP spoofing is
  trivial because ARP is unauthenticated. A man-in-the-middle both reads and
  silently rewrites sensor data.
- TLS with **server-certificate validation against a trusted CA** restores all
  three: confidentiality (attacker sees only ciphertext), integrity (any
  tamper breaks the record MAC), and server authentication (the rogue cert is
  rejected — `unknown ca`).
- The protection comes from **validation**, not from TLS alone. A client that
  sets `cert_reqs=CERT_NONE` / `tls_insecure_set(True)` completes a handshake
  with the attacker's rogue certificate and is fully MITM-able again. This is a
  common real-world IoT bug (firmware that disables cert checks "to make it
  work").

## Attack · impact · defense · residual risk

| Attack | Impact | Defense | Residual risk |
|--------|--------|---------|---------------|
| ARP spoof + plaintext MITM | Read & forge sensor data; mislead control logic | TLS + CA validation on every client | Compromise of the CA key; a client shipped with validation disabled |
| Rogue-cert TLS MITM | Full MITM if client does not validate | Enforce `CERT_REQUIRED` + hostname/SAN check; certificate pinning | Pinned-cert rotation/management; endpoint compromise |
