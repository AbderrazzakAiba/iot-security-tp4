"""TP4 Part C.2 - Correlation Power Analysis (CPA) on AES, in NumPy.

For each of the 256 guesses for one AES key byte:
  1. hypothesise the intermediate value  Sbox(plaintext ^ guess)  for every trace,
  2. map it to a power model (Hamming weight),
  3. correlate that hypothesis with the real traces at every time sample
     (Pearson correlation across traces),
  4. keep the maximum absolute correlation.
The correct key byte is the guess whose hypothesis best matches the measured
power -> it shows a sharp correlation peak while wrong guesses stay near zero.

Writes results/cpa_correlation.png and prints the recovered byte.

Usage:  python gen_traces.py && python cpa.py
"""
import os
import numpy as np
import matplotlib
matplotlib.use("Agg")                 # no display in the lab
import matplotlib.pyplot as plt
from aes_sbox import SBOX, HW

OUT_DIR = os.path.join("..", "results")
os.makedirs(OUT_DIR, exist_ok=True)

traces = np.load("traces.npy")        # shape (N, T)
plaintexts = np.load("plaintexts.npy")
true_key = int(np.load("true_key.npy")[0])
N, T = traces.shape
print(f"loaded {N} traces x {T} samples")


def correlation_for_guess(guess):
    """Pearson r between the HW hypothesis and each time sample. Returns (T,)."""
    hyp = HW[SBOX[plaintexts ^ guess]]            # (N,) power model
    hyp = hyp - hyp.mean()
    tr = traces - traces.mean(axis=0, keepdims=True)
    num = hyp @ tr                                 # (T,) covariance * N
    den = np.sqrt((hyp @ hyp) * np.sum(tr * tr, axis=0))
    den[den == 0] = np.nan
    return num / den


# Max |correlation| over time for every one of the 256 key guesses.
peak = np.zeros(256)
best_curve = None
for g in range(256):
    r = correlation_for_guess(g)
    peak[g] = np.nanmax(np.abs(r))

recovered = int(np.argmax(peak))
best_curve = correlation_for_guess(recovered)
ranking = np.argsort(peak)[::-1]

print(f"recovered key byte : 0x{recovered:02X}")
print(f"true key byte      : 0x{true_key:02X}")
print(f"-> {'CORRECT' if recovered == true_key else 'WRONG'}")
print(f"top-5 guesses by peak correlation: "
      + ", ".join(f"0x{g:02X}({peak[g]:.3f})" for g in ranking[:5]))

# --- plot ---
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4))

ax1.bar(range(256), peak, width=1.0, color="#9aa0a6")
ax1.bar(recovered, peak[recovered], width=2.5, color="#d93025",
        label=f"recovered 0x{recovered:02X}")
ax1.set_title("Max |correlation| per key-byte guess")
ax1.set_xlabel("key-byte guess (0-255)")
ax1.set_ylabel("max |Pearson r|")
ax1.legend()

for g in range(256):
    if g != recovered:
        ax2.plot(correlation_for_guess(g), color="#c8ccd0", linewidth=0.5)
ax2.plot(best_curve, color="#d93025", linewidth=2.0,
         label=f"correct key 0x{recovered:02X}")
ax2.set_title("Correlation vs time (peak = leak sample)")
ax2.set_xlabel("time sample")
ax2.set_ylabel("Pearson r")
ax2.legend()

fig.tight_layout()
out = os.path.join(OUT_DIR, "cpa_correlation.png")
fig.savefig(out, dpi=130)
print(f"saved plot: {out}")
