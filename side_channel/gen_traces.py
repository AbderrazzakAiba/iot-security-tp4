"""TP4 Part C.2 - generate a power-trace set for CPA.

A real CPA uses measured traces (e.g. the ASCAD ATmega dataset or the example
traces shipped with ChipWhisperer). Those are multi-gigabyte downloads and need
internet, which this isolated lab does not have, so we synthesise an equivalent
set from the standard leakage model used to TEACH CPA:

    power(t*) = HW( Sbox(plaintext ^ key) ) + Gaussian noise

i.e. at one "leak sample" the device's power consumption is proportional to the
Hamming weight of the S-box output of the first AddRoundKey/SubBytes step; every
other sample is pure noise. This is exactly the ATmega AES leakage ASCAD
captures, so the CPA code is identical to what you would run on real traces --
only the .npy loading would change. The true key byte is saved only so the
attack can be scored; CPA itself never uses it.

Usage:  python gen_traces.py
"""
import numpy as np
from aes_sbox import SBOX, HW

RNG = np.random.default_rng(1234)

N_TRACES = 3000          # power traces captured
N_SAMPLES = 50           # time samples per trace
LEAK_SAMPLE = 20         # the instant SubBytes leaks
NOISE_SIGMA = 2.0        # measurement noise (higher = harder, more traces needed)
TRUE_KEY_BYTE = 0x2B     # secret we will recover (byte 0 of the AES key)

plaintexts = RNG.integers(0, 256, size=N_TRACES, dtype=np.uint8)

# Leakage at the leak sample: Hamming weight of the S-box output.
sbox_out = SBOX[plaintexts ^ TRUE_KEY_BYTE]
leak = HW[sbox_out]

traces = RNG.normal(0.0, NOISE_SIGMA, size=(N_TRACES, N_SAMPLES))
traces[:, LEAK_SAMPLE] += leak      # plant the data-dependent leak

np.save("traces.npy", traces)
np.save("plaintexts.npy", plaintexts)
np.save("true_key.npy", np.array([TRUE_KEY_BYTE], dtype=np.uint8))

print(f"saved {N_TRACES} traces x {N_SAMPLES} samples")
print(f"leak planted at sample {LEAK_SAMPLE}, noise sigma={NOISE_SIGMA}")
print(f"true key byte (for scoring only): 0x{TRUE_KEY_BYTE:02X}")
