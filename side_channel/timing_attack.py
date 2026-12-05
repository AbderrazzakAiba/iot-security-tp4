"""TP4 Part C.1 - Timing side-channel on a secret comparison.

A lock checks a secret PIN/token with a naive byte-by-byte comparison that
returns as soon as the first wrong byte is found (early exit). The time taken
therefore leaks HOW MANY leading bytes were correct. An attacker who can time
the response recovers the secret one byte at a time, turning an infeasible
256^L brute force into 256*L guesses.

We then switch to hmac.compare_digest (constant-time) and show the leak is gone.

This mirrors Session 7: timing side-channels (Lucky Thirteen) that are invisible
to code review but detectable statistically (ctgrind / dudect).

Usage:  python timing_attack.py
"""
import hmac
import time
import statistics

SECRET = b"S3cr3tPIN"             # what the attacker tries to recover
ALPHABET = [bytes([c]) for c in range(32, 127)]   # printable ASCII
# Per-matching-byte work, inflated so the timing signal beats OS jitter in a
# classroom demo. A real target leaks nanoseconds; S7's dudect finds those
# statistically. Here we make it visible with a short busy delay.
DELAY_PER_BYTE = 6e-5


def insecure_compare(secret: bytes, guess: bytes) -> bool:
    """VULNERABLE: early-exit comparison. Time grows with the correct prefix."""
    if len(secret) != len(guess):
        return False
    for a, b in zip(secret, guess):
        if a != b:
            return False            # <-- early exit leaks the position
        # simulate per-byte processing that a real device would do
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < DELAY_PER_BYTE:
            pass
    return True


def secure_compare(secret: bytes, guess: bytes) -> bool:
    """FIX: constant-time comparison (no data-dependent early exit)."""
    return hmac.compare_digest(secret, guess)


def time_guess(oracle, candidate: bytes, repeats: int = 60) -> float:
    """Minimum response time over several runs. The minimum is the cleanest
    estimator for a timing attack: OS jitter only ever ADDS time, so the fastest
    observed run is closest to the true data-dependent compute time."""
    best = float("inf")
    for _ in range(repeats):
        t0 = time.perf_counter()
        oracle(SECRET, candidate)
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return best


def recover(oracle, length: int, label: str):
    print(f"\n=== attacking {label} comparison ===")
    recovered = bytearray(b"\x00" * length)
    for pos in range(length):
        best_char, best_time = None, -1.0
        for ch in ALPHABET:
            candidate = bytes(recovered[:pos]) + ch + b"\x00" * (length - pos - 1)
            t = time_guess(oracle, candidate)
            if t > best_time:
                best_time, best_char = t, ch
        recovered[pos] = best_char[0]
        print(f"  position {pos}: best byte = {chr(recovered[pos])!r} "
              f"(min {best_time*1e6:7.1f} us)")
    guess = bytes(recovered)
    ok = guess == SECRET
    print(f"  recovered: {guess!r}  -> {'MATCH (secret leaked!)' if ok else 'wrong'}")
    return ok


if __name__ == "__main__":
    print(f"secret length known to attacker: {len(SECRET)} bytes")
    leaked = recover(insecure_compare, len(SECRET), "VULNERABLE early-exit")
    safe = recover(secure_compare, len(SECRET), "constant-time hmac.compare_digest")
    print("\n=== summary ===")
    print(f"  early-exit  : secret recovered = {leaked}")
    print(f"  compare_digest: secret recovered = {safe}")
