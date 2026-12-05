# Part B — Replay: results

Isolated Docker network, plaintext broker (`1883`). Replay is an application-layer
problem (command freshness), independent of the Part A transport encryption, so
it is shown on the plaintext path where capture is simplest.

Lock command verification lives in `lock.py` (`SECURE_CMD=1`); the owner signs in
`phone.py` (`SIGN=1`) with a pre-shared key (`shared/psk.key`) that the attacker
never has.

## What was done

| Step | Action | Result | Evidence |
|------|--------|--------|----------|
| 1 Capture | Attacker subscribes and grabs one `unlock` | got `{"cmd":"unlock"}` | `partB.sh capture` |
| 2 Replay (vulnerable) | Resend the captured command | **lock opens again** | lock log `DOOR OPEN` on resend |
| 3 Defense | Signed command: counter + timestamp + nonce + HMAC | first command accepted once | `command verified (authentic + fresh)` |
| 4 Replay (defended) | Resend the captured signed command | **rejected** | `REJECTED: replayed nonce (already used)` |
| 5 Reordering | Deliver an old/lower counter | **rejected** | `REJECTED: old/reordered counter 2 <= 2` |
| 6 Delayed delivery | Timestamp 120 s old (window = 30 s) | **rejected** | `REJECTED: stale timestamp (outside +/-30s window)` |
| 7 Forgery | Corrupt the HMAC | **rejected** | `REJECTED: bad HMAC (forged or key mismatch)` |

## How the defended command is built

`HMAC-SHA256( PSK, "cmd|counter|ts|nonce" )`, verified at the lock with
`hmac.compare_digest`, then three freshness checks:

- **counter** strictly greater than the highest already accepted (stops replay & reordering),
- **timestamp** within +/- 30 s of now (stops delayed delivery / long-stored captures),
- **nonce** never seen before (stops replay of a message inside the time window).

This is the freshness principle from Session 6 (the challenge/nonce `c` must be
fresh and unpredictable; a reused challenge reduces to a static, replayable
secret).

## How to reproduce

```powershell
cd D:\securityTP\TP4

# --- vulnerable baseline (plaintext, unsigned) ---
docker compose up -d --build
#   terminal 1 (capture):
docker compose exec attacker bash /attacker/partB.sh capture
#   terminal 2 (owner):
docker compose exec phone python phone.py unlock         # lock opens (legit)
#   back in terminal 1 after capture returns:
docker compose exec attacker bash /attacker/partB.sh replay   # lock opens AGAIN

# --- defense: signed + fresh commands ---
"0" | Out-File -Encoding ascii shared\state\counter
docker compose -f docker-compose.yml -f docker-compose.securecmd.yml up -d --build
docker compose exec attacker bash /attacker/partB.sh capture   # capture a signed cmd
docker compose exec phone python phone.py unlock               # accepted once
docker compose exec attacker bash /attacker/partB.sh replay    # REJECTED (nonce)

# freshness edge cases
docker compose exec -e COUNTER_OVERRIDE=2 phone python phone.py unlock   # reorder -> rejected
docker compose exec -e TS_OVERRIDE=0 phone python phone.py unlock        # stale -> rejected
docker compose exec -e BREAK_HMAC=1 phone python phone.py unlock         # forged -> rejected
```

## Attack · impact · defense · residual risk

| Attack | Impact | Defense | Residual risk |
|--------|--------|---------|---------------|
| Capture & replay `unlock` | Door reopens at attacker's will | HMAC + monotonic counter + timestamp window + nonce | PSK compromise; counter/nonce state lost on reboot (needs persistence); clock drift larger than the window |
| Reordering / delayed delivery | Out-of-order or late command acted on | Counter must increase; timestamp within window | Window too wide weakens freshness; too narrow breaks on clock skew |
| Command forgery | Attacker injects arbitrary `unlock` | HMAC with pre-shared key, constant-time compare | Weak/leaked key; key stored in extractable firmware |
