#!/usr/bin/env python3
"""
near_collision_autodetect.py
Scan ANY CSV for 0x + 64-char hex columns, then:
  • list all hash-pairs with Hamming distance < threshold
  • print per-pair distance + z-score + cumulative-prob
  • footer: unique-hash count, total pairs scanned,
            expected vs observed collision rate
  • save results to CSV
"""

import re
import sys
from itertools import combinations
from math import comb, sqrt
from pathlib import Path

import pandas as pd
try:
    from scipy.stats import binom
    use_scipy = True
except ImportError:
    use_scipy = False

# ---------------- CONFIG -----------------
CSV_PATH   = "extracted_ecrecover_fields_no_duplicates.csv"
THRESHOLD  = 100
OUT_CSV    = f"low_hamming_pairs_<{THRESHOLD}.csv"
HEX_RE     = re.compile(r"^0x[0-9a-f]{64}$", re.I)
# -----------------------------------------

MEAN = 128
STD  = sqrt(256 * 0.25)


def binom_cdf_leq(k: int, n: int = 256, p: float = 0.5) -> float:
    if use_scipy:
        return binom.cdf(k, n, p)
    # tiny fallback, fine for k <= 100
    from math import comb
    return sum(comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k + 1))


def is_hex64(val: str) -> bool:
    return bool(HEX_RE.match(str(val).strip().lower()))


def detect_hash_columns(df: pd.DataFrame) -> list[str]:
    """Return columns where >50% of non-null values look like 0x+64hex."""
    hash_cols = []
    for col in df.columns:
        series = df[col].dropna().astype(str)
        if not len(series):
            continue
        ratio = series.str.match(HEX_RE).mean()
        if ratio > 0.50:                       # majority look like hashes
            hash_cols.append(col)
    return hash_cols


def hamming(a: str, b: str) -> int:
    return (int(a[2:], 16) ^ int(b[2:], 16)).bit_count()


def main(path=CSV_PATH, threshold=THRESHOLD):
    df = pd.read_csv(path)
    hash_cols = detect_hash_columns(df)

    if not hash_cols:
        sys.exit("[!] No 256-bit hash columns detected")

    print(f"[+] Auto-detected hash columns: {', '.join(hash_cols)}")

    hashes = (
        df[hash_cols]
        .stack()
        .dropna()
        .str.lower()
        .loc[lambda s: s.str.match(HEX_RE)]
        .unique()
    )
    n_hash = len(hashes)
    print(f"[+] Unique hashes to scan: {n_hash}")

    ints = [int(h[2:], 16) for h in hashes]
    h2i = dict(zip(hashes, ints))

    records = []
    for h1, h2 in combinations(hashes, 2):
        d = (h2i[h1] ^ h2i[h2]).bit_count()
        if d < threshold:
            z = (d - MEAN) / STD
            records.append((h1, h2, d, z))

    pairs = (
        pd.DataFrame(records, columns=["hash1", "hash2", "distance", "z_score"])
        .sort_values("distance")
    )

    # print pairs
    if pairs.empty:
        print(f"[!] No pairs under {threshold} bits.")
    else:
        for _, r in pairs.iterrows():
            prob = binom_cdf_leq(int(r.distance))
            print(f"{r.hash1[:12]}… ↔ {r.hash2[:12]}… "
                  f"{r.distance:3d} bits  z={r.z_score:+4.2f}  P≤{prob:.2e}")

    # footer stats
    total_pairs = comb(n_hash, 2)
    p_le = binom_cdf_leq(threshold - 1)
    expected = total_pairs * p_le
    print("\n--- Stats ---")
    print(f"total pairs examined  : {total_pairs:,}")
    print(f"expected ≤{threshold-1} bits : {expected:.2f}")
    print(f"observed ≤{threshold-1} bits : {len(pairs)} "
          f"({len(pairs)/expected:.1f} × expectation)")

    # save
    if not pairs.empty:
        pairs.to_csv(OUT_CSV, index=False)
        print(f"[+] wrote {OUT_CSV}")

if __name__ == "__main__":
    main()