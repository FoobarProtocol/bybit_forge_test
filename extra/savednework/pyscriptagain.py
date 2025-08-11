#!/usr/bin/env python3
"""
extract_ecrecover_fields.py
---------------------------
Gather (tx-id, r, s, v, validated-hash, log txHash, recovered-address,
clean-calldata) for every ecrecover invocation captured in one or more
Gnosis Safe trace CSVs.

Usage examples
--------------
# One file
python extract_ecrecover_fields.py /mnt/data/0x705199fe.csv

# Many files (glob)
python extract_ecrecover_fields.py /mnt/data/0x*.csv
"""

import argparse, json, os, sys, glob
import pandas as pd


def find_clean_calldata(df: pd.DataFrame) -> dict[str, str]:
    """
    Return { tx_hash : calldata_without_signatures } for every top-level
    execTransaction call in *df*.
    """
    clean_map: dict[str, str] = {}

    top = df[(df["FUNCTION_NAME"] == "execTransaction") & (df["CALL_DEPTH"] == 0)]
    for _, row in top.iterrows():
        txh   = row["TX_HASH"]
        cdata = row["CALL_DATA"]

        try:
            args = json.loads(row["ARGUMENTS"])
            sig_hex = args.get("signatures", "")
        except (json.JSONDecodeError, TypeError):
            sig_hex = ""

        if isinstance(sig_hex, str) and sig_hex.startswith("0x"):
            sig_hex = sig_hex[2:]
            # remove trailing signatures if present
            payload = cdata[2:] if cdata.startswith("0x") else cdata
            if payload.endswith(sig_hex):
                payload = payload[: -len(sig_hex)]
            cdata = "0x" + payload

        clean_map[txh] = cdata
    return clean_map


def extract_one(csv_path: str) -> list[dict]:
    """
    Parse one trace CSV → list of result rows (dicts).
    """
    df = pd.read_csv(csv_path)
    clean_map = find_clean_calldata(df)

    out_rows: list[dict] = []
    for _, row in df[df["FUNCTION_NAME"] == "ecrecover"].iterrows():
        txh = row["TX_HASH"]

        # ARGUMENTS → r,s,v,validated‐hash
        try:
            args = json.loads(row["ARGUMENTS"])
        except (json.JSONDecodeError, TypeError):
            continue                                # skip malformed rows

        # OUTPUTS → recovered address (usually under _unnamed_0)
        try:
            outs = json.loads(row["OUTPUTS"])
        except (json.JSONDecodeError, TypeError):
            outs = {}
        rec_addr = outs.get("_unnamed_0") or next(iter(outs.values()), None)

        out_rows.append(
            {
                "file":            os.path.basename(csv_path),
                "tx_hash":         txh,                       # canonical txHash
                "validated_hash":  args.get("hash"),
                "r":               args.get("r"),
                "s":               args.get("s"),
                "v":               args.get("v"),
                "recovered_addr":  rec_addr,
                "clean_calldata":  clean_map.get(txh),
            }
        )
    return out_rows


def main(argv: list[str]) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="+",
                    help="One or more CSV files (wildcards OK, e.g. /mnt/data/0x*.csv)")
    ap.add_argument("-o", "--outfile", default="extracted_ecrecover_fields.csv",
                    help="Where to write the combined results (CSV)")
    args = ap.parse_args(argv[1:])

    files: list[str] = sum((glob.glob(p) for p in args.csv), [])
    if not files:
        sys.exit("No matching CSV files found.")

    all_rows: list[dict] = []
    for f in files:
        all_rows.extend(extract_one(f))

    if not all_rows:
        sys.exit("No ecrecover rows found in the supplied file(s).")

    pd.DataFrame(all_rows).to_csv(args.outfile, index=False)
    print(f"✓ Wrote {len(all_rows):,} rows → {args.outfile}")


if __name__ == "__main__":
    main(sys.argv)