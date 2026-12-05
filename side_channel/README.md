# Part C — Side-channel attacks (software path)

Pure Python, no network or hardware. Needs `numpy` and `matplotlib`.

## C.1 Timing attack — `timing_attack.py`

A lock checks a secret with an **early-exit** byte comparison, so the response
time leaks how many leading bytes are correct. The attacker recovers the secret
one byte at a time (256·L guesses instead of 256^L).

```powershell
python timing_attack.py
```

Result:
- Vulnerable `insecure_compare`: secret `S3cr3tPIN` fully recovered; the median
  response time rises by one fixed step per correct byte.
- `hmac.compare_digest` (constant-time): times are flat (~0.4 µs, no trend) and
  recovery fails.

The attack uses the **minimum** time over repeats, because OS jitter only adds
time. Session 7's `dudect`/`ctgrind` detect exactly this kind of leak
statistically (the Lucky Thirteen family).

## C.2 Power analysis — `gen_traces.py` + `cpa.py` + `aes_sbox.py`

Correlation Power Analysis recovers one AES key byte.

```powershell
python gen_traces.py     # build the trace set
python cpa.py            # run CPA, writes ../results/cpa_correlation.png
```

Result: recovered key byte `0x2B` (correct). Peak |correlation| ≈ 0.57 for the
right guess vs ≈ 0.11 for all others — a clean, unambiguous spike at the leak
sample. Plot: `results/cpa_correlation.png`.

**About the traces.** A real CPA uses measured traces (ASCAD ATmega dataset, or
ChipWhisperer's example captures). Those are multi-GB and need internet, which
this isolated lab does not have, so `gen_traces.py` synthesises traces from the
standard teaching leakage model `power = HW(Sbox(pt ⊕ key)) + noise`. The CPA in
`cpa.py` is identical to what runs on real traces — swapping in a real `.npy`
(or ASCAD `.h5`) only changes the loading lines, not the attack.

## C.3 Countermeasures (discussion)

| Countermeasure | Idea | Cost on a constrained IoT device |
|----------------|------|----------------------------------|
| **Constant-time code** | No secret-dependent branches, memory indexing or early exits (`hmac.compare_digest`, bitsliced S-box) | Low for comparisons; a constant-time AES S-box is slower/larger than a table lookup |
| **Masking** | Split each secret value into random shares so measured power is decorrelated from the real value | High: 1st-order masking roughly doubles time/RAM; higher orders cost more and need good randomness |
| **Hiding** | Lower the signal-to-noise ratio: add noise, random delays, shuffle operation order, balance power | Moderate; random delays hurt real-time behaviour and can be averaged away with enough traces |

Key point (Session 7): these raise the **number of traces / measurements** an
attacker needs, trading performance and energy — which matter most on exactly
the constrained devices that are hardest to protect. Defence in depth combines
them (e.g. masking + hiding) rather than relying on one.

## Attack · impact · defense · residual risk

| Attack | Impact | Defense | Residual risk |
|--------|--------|---------|---------------|
| Timing on secret compare | Recover PIN/token byte-by-byte remotely | Constant-time compare (`hmac.compare_digest`) | Other non-constant-time paths (crypto, parsing); cache-timing |
| CPA on AES | Recover key byte-by-byte with physical access | Masking + hiding; constant-time primitives | Higher-order / template attacks; imperfect masking; needs more traces, not impossible |
