#!/usr/bin/env python3
"""
near_collision_report.py
------------------------

Scan a CSV that contains Keccak-256 hashes (e.g. Gnosis Safe
`h712` / `h191`) and:

1.  list every unordered hash-pair with Hamming distance < threshold;
2.  show each pair’s #bits, z-score, cumulative-probability;
3.  print a footer summarising: unique hashes, total pairs scanned,
    expected #collisions under the null (random) model, and how rare
    your observed count is.

Outputs:
    * table to stdout
    * pairs CSV  -> low_hamming_pairs_<TH>.csv
"""

import pandas as pd
from itertools import combinations
from math import comb, sqrt
from pathlib import Path

try:
    from scipy.stats import binom
    _has_scipy = True
except ImportError:
    _has_scipy = False
    print("[i] SciPy not installed; using a fallback for binomial tail")

# ---------------- CONFIGURE ---------------------------------
CSV_PATH   = "safe_signature_catalogue.csv"
HASH_COLS  = ("h712", "h191")
THRESHOLD  = 100                 # < 100 bits
OUT_CSV    = f"low_hamming_pairs_<{THRESHOLD}.csv"
# ------------------------------------------------------------

MEAN = 128            # mean Flips in 256-bit XOR
STD  = sqrt(256*0.25) # == 8

def binom_cdf_leq(k: int, n: int = 256, p: float = 0.5) -> float:
    """Pr( X ≤ k ) for X~Binom(n,p).  Uses SciPy if present else naive sum."""
    if _has_scipy:
        return binom.cdf(k, n, p)
    # fallback – fine for k=100
    from math import comb
    return sum(comb(n, i)*(p**i)*((1-p)**(n-i)) for i in range(k+1))

def hamming(a: str, b: str) -> int:
    return (int(a[2:], 16) ^ int(b[2:], 16)).bit_count()

def main():
    # 1) ingest
    df = pd.read_csv(CSV_PATH, usecols=list(HASH_COLS)).fillna("")
    hashes = (
        df.stack()
          .str.lower()
          .loc[lambda s: s.str.match(r"^0x[0-9a-f]{64}$")]
          .unique()
    )
    n_hash = len(hashes)
    print(f"[+] Unique valid hashes: {n_hash}")

    # pre-compute ints
    h2i = {h: int(h[2:], 16) for h in hashes}

    # 2) pairwise scan
    records = []
    for h1, h2 in combinations(hashes, 2):
        d = (h2i[h1] ^ h2i[h2]).bit_count()
        if d < THRESHOLD:
            z = (d - MEAN) / STD
            records.append((h1, h2, d, z))

    pairs = pd.DataFrame(records, columns=["hash1", "hash2", "distance", "z_score"]
                         ).sort_values("distance")

    # 3) print each pair
    if pairs.empty:
        print(f"[!] No pairs under {THRESHOLD} bits.")
    else:
        print("\nNear-collision pairs (<{} bits):\n".format(THRESHOLD))
        for _, row in pairs.iterrows():
            cprob = binom_cdf_leq(int(row.distance))
            print(f"{row.hash1[:12]}…  ↔  {row.hash2[:12]}… "
                  f"= {row.distance:3d} bits  (z={row.z_score:+5.2f},  P≤={cprob:.2e})")

    # 4) footer stats
    total_pairs = comb(n_hash, 2)
    p_le_thr    = binom_cdf_leq(THRESHOLD-1)  # strictly less than threshold
    expected    = total_pairs * p_le_thr
    observed    = len(pairs)
    rarity      = observed / expected if expected else float("inf")

    print("\n---  Summary  ---")
    print(f"Hashes scanned                : {n_hash}")
    print(f"Pair combinations             : {total_pairs:,}")
    print(f"Threshold (<{THRESHOLD} bits)  : P≤ {p_le_thr:.3e}")
    print(f"Expected #random collisions   : {expected:.2f}")
    print(f"Observed collisions           : {observed}")
    print(f"Observed / expected ratio     : {rarity:.1f}×")

    # 5) export csv
    if not pairs.empty:
        pairs.to_csv(OUT_CSV, index=False)
        print(f"\n[+] Detailed CSV written → {OUT_CSV}")

# -----------------------------------------------------------------
if __name__ == "__main__":
    main()