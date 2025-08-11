#!/usr/bin/env python3

import pandas as pd
from itertools import combinations
from pathlib import Path

def hamming_distance(hex_a: str, hex_b: str) -> int:
    """Return bit-count of XOR of two 0x-prefixed 256-bit hex strings."""
    return (int(hex_a[2:], 16) ^ int(hex_b[2:], 16)).bit_count()

def find_close_pairs(
        csv_path: str | Path,
        hash_columns: tuple[str, str] = ('h712', 'h191'),
        threshold: int = 100
    ) -> pd.DataFrame:
    """
    Scan the given CSV and return all hash-pairs whose Hamming distance
    is strictly less than `threshold` bits.

    Parameters
    ----------
    csv_path : str | Path
        Path to the CSV with hash columns.
    hash_columns : tuple[str, str]
        One or more column names to pull hashes from.  All rows in all
        listed columns are pooled into a single unique set.
    threshold : int
        Max Hamming distance (bits) that constitutes a 'near-collision'.

    Returns
    -------
    pandas.DataFrame with columns:
        ['hash1', 'hash2', 'distance']
    """
    # 1) ingest & collect hashes
    df = pd.read_csv(csv_path, usecols=list(hash_columns)).fillna('')
    all_hex = (
        df.stack()                          # long form
          .str.lower()
          .loc[lambda s: s.str.match(r'^0x[0-9a-f]{64}$')]  # validity filter
          .unique()
    )
    # 2) int conversion cache for faster XOR
    hex2int = {h: int(h[2:], 16) for h in all_hex}

    # 3) pairwise scan
    records = []
    for h1, h2 in combinations(all_hex, 2):
        d = (hex2int[h1] ^ hex2int[h2]).bit_count()
        if d < threshold:
            records.append({'hash1': h1, 'hash2': h2, 'distance': d})

    return pd.DataFrame(records).sort_values('distance')

# ------------ usage example ------------
if __name__ == "__main__":
    pairs_df = find_close_pairs(
        csv_path="safe_signature_catalogue.csv",
        hash_columns=('h712', 'h191'),   # or ('h712',) if you only want 712’s
        threshold=100
    )
    print(f"Found {len(pairs_df)} near-collision pairs.")
    pairs_df.to_csv("low_hamming_pairs_<100.csv", index=False)
