#!/usr/bin/env python3
"""
fetch_traces.py
Download full debug_traceTransaction output (callTracer) for every tx-hash
found in `tx1` and `tx2` columns of a CSV.

Usage:
  export TENDERLY_NODE_ACCESS_KEY=xxxxxxxxxxxxxxxx      # 32-char key
  python fetch_traces.py low_hamming_pairs_fullinfo.csv traces.jsonl \
         --batch 10 --concurrency 4
"""

import argparse, asyncio, json, os, sys, itertools, uuid
from pathlib import Path

import aiohttp
import pandas as pd

JSONRPC_VERSION = "2.0"
TRACER_OPTS     = {"tracer": "callTracer"}         # change if you prefer stackTracer, etc.

def unique_txhashes(csv_path: Path) -> list[str]:
    df = pd.read_csv(csv_path, usecols=["tx1", "tx2"])
    hashes = pd.unique(df[["tx1", "tx2"]].values.ravel("K"))
    return [h for h in hashes if isinstance(h, str) and h.lower().startswith("0x")]

def mk_batches(items, n):
    "Yield successive n-sized chunks from iterable"
    it = iter(items)
    while (batch := list(itertools.islice(it, n))):
        yield batch

async def fetch_batch(session, url, batch, id_offset):
    # Build the array-of-calls for this chunk
    payload = [
        {
            "jsonrpc": JSONRPC_VERSION,
            "id": id_offset + idx,
            "method": "debug_traceTransaction",
            "params": [tx, TRACER_OPTS],
        }
        for idx, tx in enumerate(batch)
    ]
    async with session.post(url, json=payload) as resp:
        resp.raise_for_status()
        return await resp.json()

async def main(csv_path, out_path, batch_size, concurrency):
    access_key = os.getenv("TENDERLY_NODE_ACCESS_KEY")
    if not access_key:
        sys.exit("❌  Set TENDERLY_NODE_ACCESS_KEY in your environment first.")

    url        = f"https://mainnet.gateway.tenderly.co/{access_key}"
    tx_hashes  = unique_txhashes(csv_path)
    print(f"→ Found {len(tx_hashes):,} unique tx hashes")

    sem        = asyncio.Semaphore(concurrency)
    tasks      = []
    results    = {}

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None)) as session:
        id_offset = 0
        for batch in mk_batches(tx_hashes, batch_size):
            async def bound_fetch(b=batch, offset=id_offset):
                async with sem:
                    for item in await fetch_batch(session, url, b, offset):
                        results[item["id"]] = item
                return
            tasks.append(asyncio.create_task(bound_fetch()))
            id_offset += len(batch)

        await asyncio.gather(*tasks)

    # Map RPC-id → tx-hash so the output is keyed by the hash itself
    id_to_tx = {idx: tx for idx, tx in enumerate(tx_hashes)}
    with open(out_path, "w") as fh:
        for rpc_id, obj in sorted(results.items()):
            tx = id_to_tx.get(rpc_id, f"<unknown id:{rpc_id}>")
            fh.write(json.dumps({"txHash": tx, **obj}, separators=(",", ":")) + "\n")

    print(f"✅  Wrote {len(results):,} trace objects to {out_path}")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("csv",        type=Path, help="CSV with tx1/tx2 columns")
    p.add_argument("output",     type=Path, help="Where to write .jsonl")
    p.add_argument("--batch",    type=int,  default=10,  help="JSON-RPC batch size")
    p.add_argument("--concurrency", type=int, default=4, help="Simultaneous HTTP POSTs")
    args = p.parse_args()

    asyncio.run(main(args.csv, args.output, args.batch, args.concurrency))