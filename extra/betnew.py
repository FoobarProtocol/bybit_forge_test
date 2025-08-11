#!/usr/bin/env python3
"""
safe_doublehash_collision_fast.py  –  shared-counter, FIXED struct order
"""
import os, sys, re, argparse, getpass, time, requests, multiprocessing as mp
from typing import List, Tuple, Dict
from tqdm import tqdm
from eth_utils import keccak, encode_hex, to_int
from eth_abi import encode as abi_encode, decode as abi_decode
from Crypto.Hash import keccak as keccak_fast

# ── constants ────────────────────────────────────────────────────────────────
PREFIX_EIP712 = b"\x19\x01"
PREFIX_EIP191 = bytes.fromhex("19457468657265756d205369676e6564204d6573736167653a0a3332")
SAFE_TX_TYPEHASH = bytes.fromhex(
    "bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8"
)
EXEC_SIG = (
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)"
)
EXEC_SEL = keccak(EXEC_SIG.encode())[:4]
ABI_TYPES = [
    "address","uint256","bytes","uint8",
    "uint256","uint256","uint256",
    "address","address","bytes"
]

def k256(buf: bytes) -> bytes:
    h = keccak_fast.new(digest_bits=256); h.update(buf); return h.digest()

def b(h:str)->bytes:
    h=re.sub(r"\s+","",h); h=h[2:] if h.startswith("0x") else h
    return bytes.fromhex(h.zfill(len(h)+len(h)%2))

def domain32(h): return b(h).rjust(32,b"\x00")[-32:]

def encode_struct(tx:Dict)->bytes:
    return abi_encode(
        ["bytes32","address","uint256","bytes32","uint8",
         "uint256","uint256","uint256","address","address","uint256"],
        [SAFE_TX_TYPEHASH, tx["to"], tx["value"], k256(tx["data"]), tx["operation"],
         tx["safeTxGas"], tx["dataGas"], tx["gasPrice"],
         tx["gasToken"], tx["refundReceiver"], tx["nonce"]]
    )

def compute_hashes(tx,dom):
    safe=k256(encode_struct(tx))
    data=PREFIX_EIP712+dom+safe
    return safe,data,k256(data)

def mutated_digest(L): return k256(PREFIX_EIP191+L)

# … (rest of file identical to the previous shared-counter version, but:
#     replace every 'baseGas' field name with 'dataGas')
