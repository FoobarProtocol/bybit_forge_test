#!/usr/bin/env python3
"""
convert_json_to_csv.py
──────────────────────
Convert every 0x*.json returned by Token Flow to a CSV
with proper column headings.

Usage:
  python3 convert_json_to_csv.py
"""

import json
import csv
import glob
from pathlib import Path

def json_to_csv(path: Path) -> None:
    """
    Convert one Token Flow result JSON (file `path`)
    to a CSV with the same stem (path.stem + '.csv').
    """
    with path.open("r", encoding="utf-8") as f:
        doc = json.load(f)

    # Defensive checks in case structure ever changes
    if "result" not in doc or "columns" not in doc["result"]:
        print(f"[!] {path.name}: missing expected keys – skipped.")
        return

    cols_meta = doc["result"]["columns"]   # list of {"name": "...", "type": ...}
    rows      = doc["result"]["rows"]

    headers   = [c["name"] for c in cols_meta]

    out_path  = path.with_suffix(".csv")
    with out_path.open("w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(headers)
        writer.writerows(rows)

    print(f"[✓] {path.name}  →  {out_path.name}  ({len(rows)} rows)")


def main():
    # Match ALL .json files that start with "0x" in this directory
    for json_file in glob.glob("0x*.json"):
        json_to_csv(Path(json_file))

    print("\nDone – check the .csv files in this folder.")


if __name__ == "__main__":
    main()