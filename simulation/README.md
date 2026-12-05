# TP4 — Interactive simulation

A single self-contained page, `index.html`, that reproduces the three TP4
attacks and their defenses visually, so you can rehearse the whole lab before
moving to ESP32 hardware. No install, no server, no internet.

## Open it

Double-click `index.html` (or drag it into any browser). Everything runs in the
browser; nothing leaves your machine.

## What's inside

- **A · Man-in-the-Middle** — start the sensor stream, enable ARP spoofing, turn
  on tampering (21→80), and switch the defense between plaintext, TLS+validation,
  and TLS-without-validation. Watch packets route through the attacker, the lock
  LCD show forged values, and the rogue certificate get rejected under TLS.
- **B · Replay** — send an unlock, capture it, replay it. Toggle the defense
  (HMAC + counter + timestamp + nonce) and see replay, reordering, delayed
  delivery and forgery each rejected with its reason.
- **C · Side-channel** — run the timing attack (recovers `S3cr3tPIN`, then fails
  once the compare is constant-time), and run a real CPA computed live in the
  browser that recovers AES key byte `0x2B` with a clean correlation peak.

## Live control panel (runs the REAL lab)

`index.html` only *simulates*. To drive the **real** Docker/Python steps from a
page of buttons, run the local control server and open the panel:

```powershell
cd D:\securityTP\TP4
python simulation\lab_server.py      # needs Docker Desktop running
```
then open **http://127.0.0.1:8777**. Each button runs a real, whitelisted step
(`docker compose ...`, the attack scripts, the side-channel scripts) and streams
its live output into the page. `control.html` is the panel; `lab_server.py` is a
stdlib-only localhost server (binds 127.0.0.1, fixed actions only — never an
arbitrary command from the page).

- `index.html` — pure front-end simulation (no backend, shareable, demo backup).
- `control.html` + `lab_server.py` — live panel that executes the real files.

## Relation to the real lab

The simulation mirrors the behaviour of the working Docker/Python implementation
in the parent folder (`docker-compose*.yml`, `attacker/`, `side_channel/`). It is
a teaching/validation aid and a demo backup — the graded deliverables (pcaps,
scripts, CPA plot) come from the real implementation, not from this page.
