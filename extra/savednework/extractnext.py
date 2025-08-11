#!/usr/bin/env python3
"""
build_rowsummary.py
-------------------
Compute <100-bit Hamming pairs from a chosen set of hash columns,
then emit a CSV in the exact layout of `low_hamming_pairs_rowsummary.csv`.
"""

import argparse, json, re, sys
from itertools import combinations
from math import comb, sqrt
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import binom


# ------------------------------------------------------------------
HEX64 = re.compile(r"^0x[0-9a-f]{64}$", re.I)
MEAN, STD = 128, sqrt(256 * 0.25)


def valid_hex_series(series: pd.Series) -> pd.Series:
    return series.astype(str).str.lower().str.strip().loc[lambda s: s.str.match(HEX64)]


def hamming(h1: str, h2: str) -> int:
    return (int(h1[2:], 16) ^ int(h2[2:], 16)).bit_count()


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--csv", required=True, help="input CSV file")
    p.add_argument("--hash-cols", required=True,
                   help="comma-separated column names that contain the message hash "
                        "(e.g. 'validated_hash' or 'h712,h191')")
    p.add_argument("--threshold", type=int, default=100, help="bits < threshold to keep")
    p.add_argument("--out", default="rowsummary.csv", help="output CSV filename")
    return p.parse_args()


def main():
    args = parse_args()
    df = pd.read_csv(args.csv)
    df.columns = [c.lower() for c in df.columns]          # normalise headers
    hash_cols = [c.strip().lower() for c in args.hash_cols.split(",")]

    missing = [c for c in hash_cols if c not in df.columns]
    if missing:
        sys.exit(f"[X] Hash column(s) not found: {', '.join(missing)}")

    # 1) collect DISTINCT hashes from chosen cols
    all_hashes = (
        df[hash_cols]
        .stack()
        .pipe(valid_hex_series)
        .unique()
    )
    n_hash = len(all_hashes)
    print(f"[+] Unique message hashes in chosen columns: {n_hash}")

    # int-cache for XOR
    h2i = {h: int(h[2:], 16) for h in all_hashes}

    # 2) pairwise scan
    recs = []
    for h1, h2 in combinations(all_hashes, 2):
        d = (h2i[h1] ^ h2i[h2]).bit_count()
        if d < args.threshold:
            recs.append((h1, h2, d))

    if not recs:
        print("[-] No pairs under threshold.")
        return

    pairs = pd.DataFrame(recs, columns=["hash1", "hash2", "distance"]) \
            .sort_values("distance") \
            .reset_index(drop=True)

    # 3) attach metadata for each hash (first row where it appears)
    def meta(h):
        row = df.loc[(df[hash_cols] == h).any(axis=1)].iloc[0]
        return dict(
            tx=row.get("tx_hash", ""),
            proxy=row.get("proxy", ""),
            r=row.get("r", ""),
            s=row.get("s", ""),
            v=row.get("v", ""),
        )

    rows = []
    for idx, r in pairs.iterrows():
        m1, m2 = meta(r.hash1), meta(r.hash2)
        rows.append({
            "pair_id": idx,
            "distance": r.distance,
            "tx1": m1["tx"], "hash1": r.hash1, "hash1_type": hash_cols[0],
            "proxy1": m1["proxy"], "r1": m1["r"], "s1": m1["s"], "v1": m1["v"],
            "tx2": m2["tx"], "hash2": r.hash2, "hash2_type": hash_cols[-1],
            "proxy2": m2["proxy"], "r2": m2["r"], "s2": m2["s"], "v2": m2["v"],
        })

    out = pd.DataFrame(rows)

    # 4) comparative flags + row_summary
    def eq(a, b): return "same" if str(a) == str(b) else "diff"
    out["same_tx"] = out.tx1 == out.tx2
    out["proxy_relation"] = out.apply(lambda r: eq(r.proxy1, r.proxy2), axis=1)
    out["r_relation"] = out.apply(lambda r: eq(r.r1, r.r2), axis=1)
    out["s_relation"] = out.apply(lambda r: eq(r.s1, r.s2), axis=1)
    out["v_relation"] = out.apply(lambda r: eq(r.v1, r.v2), axis=1)

    def v_delta(r):
        try:
            return int(r.v1, 16) - int(r.v2, 16)
        except Exception:
            return np.nan
    out["v_delta"] = out.apply(v_delta, axis=1)

    # row_summary (exact style)
    def row_summary(r):
        z = (r.distance - MEAN) / STD
        p = binom.cdf(r.distance, 256, 0.5)
        parts = [
            f"{r.distance}-bit gap ({z:+.2f}σ; P≤{p:.2e}).",
            f"{r.hash1_type} vs {r.hash2_type}.",
            "Same tx." if r.same_tx else "Different tx.",
            f"proxy {r.proxy_relation}, r {r.r_relation}, s {r.s_relation}.",
        ]
        if not np.isnan(r.v_delta):
            parts.append(f"vΔ={int(r.v_delta)} ({r.v_relation}).")
        return " ".join(parts)
    out["row_summary"] = out.apply(row_summary, axis=1)

    # 5) save
    out.to_csv(args.out, index=False)
    print(f"[+] Saved {len(out)} pairs → {args.out}")


if __name__ == "__main__":
    main()