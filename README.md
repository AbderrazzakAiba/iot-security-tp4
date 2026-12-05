# TP4 — Man-in-the-Middle, Replay and Side-Channel Attacks

IoT Security & Cybersecurity (Master 2, University of El Oued). Team of 2.

A small IoT system is attacked three ways on an **isolated network**, then each
weakness is fixed and the attack is shown to stop working.

> **Ethics / scope:** every attack runs only inside this isolated lab (the
> Docker `internal` network, or an isolated ESP32 access point with no
> internet). No scanning or attacking of any real, university, home or internet
> system.

## System under test

| Component | Role | Docker | Real device (hardware path) |
|-----------|------|--------|-----------------------------|
| `broker`  | MQTT broker (Mosquitto) | container `172.30.0.10` | laptop (gateway) |
| `sensor`  | Temperature sensor | container `172.30.0.11` | ESP32-S3 + DHT11 |
| `lock`    | Smart lock + display | container `172.30.0.12` | ESP32-S3 + servo + LED + LCD |
| `phone`   | Owner app (`unlock`/`lock`) | container `172.30.0.13` | Python on the gateway laptop |
| `attacker`| Sniff, ARP-spoof, modify, replay | container `172.30.0.20` | 2nd laptop (Linux) |

MQTT topics: `home/livingroom/temperature` and `home/frontdoor/command`.

## Repository layout

```
TP4/
├── docker-compose.yml                  base (vulnerable) stack
├── docker-compose.secure.yml           Part A defense: TLS + client validation
├── docker-compose.insecure-client.yml  Part A step 4b: client that skips validation
├── docker-compose.securecmd.yml        Part B defense: signed + fresh commands
├── broker/        mosquitto.conf, mosquitto-tls.conf, certs/gen_certs.sh
├── sensor/ lock/ phone/                MQTT clients (TLS + HMAC aware)
├── attacker/      arp_spoof.py, mitm_proxy.py, partA.sh, partB.sh
├── side_channel/  timing_attack.py, cpa.py, gen_traces.py, aes_sbox.py
├── simulation/    index.html           interactive, self-contained demo
├── report/        report.html          printable report (Ctrl+P -> PDF)
├── captures/      *.pcap                deliverable packet captures
└── results/       part*_*.md, cpa_correlation.png
```

## Prerequisites

- **Docker Desktop** — running (the virtual lab is built on Docker Compose).
- **Python 3.9+** — for the side-channel scripts and the control panel.
  Install the two libs the CPA needs: `pip install numpy matplotlib`.
- **OpenSSL + Bash** — to generate the lab secret and the TLS certs. On Windows
  these ship with **Git for Windows** (Git Bash).

## Install & first-time setup

Secrets and generated files are **not** committed (see `.gitignore`); you create
them once after cloning, so every clone gets its own fresh key.

```powershell
git clone https://github.com/AbderrazzakAiba/iot-security-tp4.git
cd iot-security-tp4

# 1) Lab HMAC secret (Part B defense) — a fresh 32-byte key, never committed
openssl rand -hex 32 > shared/psk.key

# 2) TLS CA + broker/rogue certs (Part A defense) — regenerated, never committed
bash broker/certs/gen_certs.sh            # Git Bash; adds MSYS_NO_PATHCONV=1 is not needed here

# 3) Build and start the isolated stack
docker compose up -d --build
docker compose ps                          # all 5 containers "Up"
```

> The base stack is deliberately **vulnerable**; the `docker-compose.*.yml`
> overlays turn on each defense. Everything runs on an `internal` Docker network
> with no route to the internet.

## One-click control panel (optional)

Instead of typing the commands, run a local page of buttons that executes the
real steps and streams their live output:

```powershell
python simulation/lab_server.py            # needs Docker Desktop running
```

Open **http://127.0.0.1:8777** and press the buttons top to bottom
(System up → Part A → Part B → Part C). The server binds to `127.0.0.1` only and
runs a fixed whitelist of commands — never arbitrary input from the page.
`simulation/index.html` is a separate, fully offline visual simulation (demo
backup).

## Reproduce — Part A (MITM)

```powershell
cd D:\securityTP\TP4
docker compose up -d --build
docker compose exec attacker bash /attacker/partA.sh sniff      # read plaintext
docker compose exec attacker bash /attacker/partA.sh modify     # 21C -> 80C (watch: docker compose logs -f lock)

# defense: TLS
bash broker/certs/gen_certs.sh            # once, generates the CA + certs
docker compose -f docker-compose.yml -f docker-compose.secure.yml up -d --build
docker compose exec attacker bash /attacker/partA.sh tls-passthrough   # ciphertext only
docker compose exec attacker bash /attacker/partA.sh tls-mitm          # rogue cert REJECTED

# step 4b: a client that skips validation stays vulnerable
docker compose -f docker-compose.yml -f docker-compose.secure.yml \
               -f docker-compose.insecure-client.yml up -d sensor
docker compose exec attacker bash /attacker/partA.sh tls-mitm          # TAMPER succeeds
```

## Reproduce — Part B (Replay)

```powershell
docker compose up -d --build
docker compose exec attacker bash /attacker/partB.sh capture    # (terminal 1)
docker compose exec phone python phone.py unlock                # (terminal 2) lock opens
docker compose exec attacker bash /attacker/partB.sh replay     # lock opens AGAIN

# defense
docker compose -f docker-compose.yml -f docker-compose.securecmd.yml up -d --build
docker compose exec attacker bash /attacker/partB.sh capture
docker compose exec phone python phone.py unlock               # accepted once
docker compose exec attacker bash /attacker/partB.sh replay    # REJECTED
```

## Reproduce — Part C (Side-channel)

```powershell
cd D:\securityTP\TP4\side_channel
python timing_attack.py          # recovers S3cr3tPIN, then fails under constant-time
python gen_traces.py; python cpa.py   # recovers AES byte 0x2B, writes ../results/cpa_correlation.png
```

## Deliverables checklist

- [x] `.pcap` captures (before/after) — `captures/`
- [x] attack scripts — `attacker/`, `side_channel/`
- [x] before/after results per defense — `results/`
- [x] CPA correlation plot — `results/cpa_correlation.png`
- [x] attack · impact · defense · residual-risk tables — `results/` and the report
- [x] report — `report/report.html`
- [x] interactive simulation (demo aid) — `simulation/index.html`

## Notes

- **Virtual path vs hardware.** Docker is the primary, reproducible path and is a
  complete TP submission (the TP allows it). The ESP32 hardware port is optional
  added value for the live demo.
- **Windows / Git Bash:** prefix `docker compose exec` script calls with
  `MSYS_NO_PATHCONV=1` so `/attacker/...` paths are not rewritten.
