#!/usr/bin/env python3
"""
Reproduces Finding 1: Exact 256-bit ECDSA Secret Nonce (k) Recovery on the
Bitcoin Puzzle Creator's 2019-06-01 Batch Transaction (17e4e323...3d3).

Zero external dependencies (Python 3.10+ standard library only).
Queries live blockchain data from blockstream.info (fallback: mempool.space),
cryptographically verifies all 14 solved multiple-of-5 private keys (#65..#130)
against the original 2015 Puzzle TX outputs, recovers the creator's exact
secret nonces k = s^-1 * (z + r * d) mod n, and tests them bit-for-bit against
plain RFC 6979 (HMAC-SHA256, extra_entropy=b"") and libsecp256k1 Low-R grinding.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
import urllib.request
from datetime import datetime, timezone

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
ALPH = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

TX_2015_PUZZLE = "08389f34c98c606322740c0be6a7125d9860bb8d5cb182c02f98461e5fa6cd15"
TX_2019_CREATOR_BATCH = "17e4e323cfbc68d7f0071cad09364e8193eedf8fefbcbd8a21b4b65717a4b3d3"
TX_2019_PUZZLE70_SOLVER = "482232a3d21b7062d1aaf88a63466fd00eabcb248ae8b92aae82e4bb833afcd7"

# Publicly solved multiple-of-5 puzzle private keys (#65..#130), verified on-chain below
SOLVED_KEYS = {
    65: 0x1A838B13505B26867,
    70: 0x349B84B6431A6C4EF1,
    75: 0x4C5CE114686A1336E07,
    80: 0xEA1A5C66DCC11B5AD180,
    85: 0x11720C4F018D51B8CEBBA8,
    90: 0x2CE00BB2136A445C71E85BF,
    95: 0x527A792B183C7F64A0E8B1F4,
    100: 0xAF55FC59C335C8EC67ED24826,
    105: 0x16F14FC2054CD87EE6396B33DF3,
    110: 0x35C0D7234DF7DEB0F20CF7062444,
    115: 0x60F4D11574F5DEEE49961D9609AC6,
    120: 0xB10F22572C497A836EA187F2E1FC23,
    125: 0x1C533B6BB7F0804E09960225E44877AC,
    130: 0x33E7665705359F04F28B88CF897C603C9,
}


def fetch_tx(txid: str) -> dict:
    for base in ("https://blockstream.info/api", "https://mempool.space/api"):
        try:
            req = urllib.request.Request(f"{base}/tx/{txid}", headers={"User-Agent": "puzzle-forensics/2.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception:
            continue
    raise RuntimeError(f"Failed to fetch tx {txid}")


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def ec_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def ec_mul(k: int, pt: tuple[int, int] = (Gx, Gy)) -> tuple[int, int]:
    res = None
    addend = pt
    while k:
        if k & 1:
            res = ec_add(res, addend)
        addend = ec_add(addend, addend)
        k >>= 1
    assert res is not None
    return res


def priv_to_p2pkh_compressed(d: int) -> str:
    x, y = ec_mul(d)
    pub = (b"\x02" if (y % 2 == 0) else b"\x03") + x.to_bytes(32, "big")
    h160 = hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()
    payload = b"\x00" + h160
    raw = payload + sha256d(payload)[:4]
    num = int.from_bytes(raw, "big")
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(ALPH[rem])
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + "".join(reversed(chars))


def rfc6979_k(priv: int, z_bytes: bytes, extra_entropy: bytes = b"") -> int:
    x = priv.to_bytes(32, "big")
    h1_int = int.from_bytes(z_bytes, "big")
    h1 = (h1_int - N).to_bytes(32, "big") if h1_int >= N else z_bytes
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1 + extra_entropy, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1 + extra_entropy, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def encode_varint(i: int) -> bytes:
    if i < 0xFD:
        return bytes([i])
    if i <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", i)
    if i <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", i)
    return b"\xff" + struct.pack("<Q", i)


def legacy_sighash(tx: dict, vin_idx: int, script_code_hex: str, hashtype: int = 1) -> bytes:
    out = bytearray()
    out += struct.pack("<I", tx["version"])
    out += encode_varint(len(tx["vin"]))
    for i, vin in enumerate(tx["vin"]):
        out += bytes.fromhex(vin["txid"])[::-1]
        out += struct.pack("<I", vin["vout"])
        if i == vin_idx:
            sc = bytes.fromhex(script_code_hex)
            out += encode_varint(len(sc)) + sc
        else:
            out += b"\x00"
        out += struct.pack("<I", vin["sequence"])
    out += encode_varint(len(tx["vout"]))
    for vo in tx["vout"]:
        out += struct.pack("<Q", vo["value"])
        spk = bytes.fromhex(vo["scriptpubkey"])
        out += encode_varint(len(spk)) + spk
    out += struct.pack("<I", tx["locktime"])
    out += struct.pack("<I", hashtype)
    return sha256d(bytes(out))


def parse_der(scriptsig_hex: str) -> tuple[int, int, int, int, int]:
    b = bytes.fromhex(scriptsig_hex)
    sig_len = b[0]
    d = b[1 : 1 + sig_len]
    r_len = d[3]
    r = int.from_bytes(d[4 : 4 + r_len], "big")
    s_pos = 4 + r_len
    s_len = d[s_pos + 1]
    s = int.from_bytes(d[s_pos + 2 : s_pos + 2 + s_len], "big")
    ht = d[2 + d[1]]
    return r, s, r_len, s_len, ht


def main() -> int:
    tx2015 = fetch_tx(TX_2015_PUZZLE)
    addr_to_puz = {v["scriptpubkey_address"]: i + 1 for i, v in enumerate(tx2015["vout"])}

    print("=== Step 1: On-Chain Address Verification of Solved Keys (#65..#130) ===")
    for n, d in sorted(SOLVED_KEYS.items()):
        derived = priv_to_p2pkh_compressed(d)
        onchain = tx2015["vout"][n - 1]["scriptpubkey_address"]
        if derived != onchain:
            print(f"[FAIL] Puzzle #{n}: derived {derived} != onchain {onchain}")
            return 1
    print(f"[PASS] All {len(SOLVED_KEYS)}/{len(SOLVED_KEYS)} private keys verified against 2015 Puzzle TX outputs.\n")

    tx = fetch_tx(TX_2019_CREATOR_BATCH)
    bt = datetime.fromtimestamp(tx["status"]["block_time"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print("=== Step 2: Creator 2019-06-01 Batch TX Nonce Recovery ===")
    print(f"TXID      : {TX_2019_CREATOR_BATCH}")
    print(f"Block/UTC : {tx['status']['block_height']} | {bt}")
    print(f"Meta      : v={tx['version']} locktime={tx['locktime']} vins={len(tx['vin'])} vouts={len(tx['vout'])} fee={tx['fee']} sat\n")

    plain_matches = 0
    low_r = 0
    high_r = 0
    low_s = 0

    print(f"{'vin':<4} | {'Puz':<5} | {'rB':<2} | {'LowR':<5} | {'LowS':<5} | {'Nonce Classification'}")
    print("-" * 82)
    for idx, vin in enumerate(tx["vin"]):
        addr = vin["prevout"]["scriptpubkey_address"]
        puz = addr_to_puz.get(addr, -1)
        r, s, r_len, s_len, ht = parse_der(vin["scriptsig"])
        is_low_r = r < (1 << 255)
        is_low_s = s <= N // 2
        low_r += int(is_low_r)
        high_r += int(not is_low_r)
        low_s += int(is_low_s)

        status = "(unsolved / fee input)"
        if puz in SOLVED_KEYS:
            d = SOLVED_KEYS[puz]
            z_bytes = legacy_sighash(tx, idx, vin["prevout"]["scriptpubkey"], ht)
            z = int.from_bytes(z_bytes, "big")
            k_rec = (pow(s, -1, N) * (z + r * d)) % N
            assert (ec_mul(k_rec)[0] % N) == r, f"k*G mismatch on puzzle #{puz}"
            k_rfc = rfc6979_k(d, z_bytes, b"")
            if k_rfc in (k_rec, (N - k_rec) % N):
                plain_matches += 1
                status = f"EXACT PLAIN RFC 6979 (k={k_rec:064x})"[:52] + "..."
            else:
                status = "NON-RFC6979"

        puz_label = f"#{puz}" if puz > 0 else "FEE"
        print(f"#{idx:<3} | {puz_label:<5} | {r_len:<2} | {str(is_low_r):<5} | {str(is_low_s):<5} | {status}")

    print("-" * 82)
    print(f"Creator 2019 Summary : Plain RFC 6979 = {plain_matches}/{len(SOLVED_KEYS)} | Low-R = {low_r}/{len(tx['vin'])} | Low-S = {low_s}/{len(tx['vin'])}")

    # Contrast control: Puzzle #70 solver 8 days later (2019-06-09)
    print("\n=== Step 3: Control Contrast — Puzzle #70 Solver (2019-06-09, 8 days later) ===")
    tx_s = fetch_tx(TX_2019_PUZZLE70_SOLVER)
    vin0 = tx_s["vin"][0]
    r, s, r_len, s_len, ht = parse_der(vin0["scriptsig"])
    d70 = SOLVED_KEYS[70]
    z_bytes = legacy_sighash(tx_s, 0, vin0["prevout"]["scriptpubkey"], ht)
    z = int.from_bytes(z_bytes, "big")
    k_rec = (pow(s, -1, N) * (z + r * d70)) % N
    assert (ec_mul(k_rec)[0] % N) == r
    found_c = None
    for c in range(1, 20):
        if rfc6979_k(d70, z_bytes, struct.pack("<I", c) + b"\x00" * 28) in (k_rec, (N - k_rec) % N):
            found_c = c
            break
    print(f"Solver TX  : {TX_2019_PUZZLE70_SOLVER} (locktime={tx_s['locktime']}, seq=0x{vin0['sequence']:08x})")
    print(f"Match      : libsecp256k1 Low-R Grinding counter = {found_c} (Bitcoin Core >= 0.17)")
    print("\nRESULT: PASS" if plain_matches == len(SOLVED_KEYS) and found_c == 5 else "\nRESULT: CHECK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
