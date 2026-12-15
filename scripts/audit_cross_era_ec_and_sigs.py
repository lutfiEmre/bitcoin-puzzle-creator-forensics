#!/usr/bin/env python3
"""
Reproduces Finding 7: Cross-Era secp256k1 Public Key, GLV Endomorphism,
Small Linear Offset (|k| <= 5000), and Global ECDSA Signature Security Audit
across 11 Confirmed Creator Transactions (2015-2023, 140 sigs, 116 puzzle pubkeys).
"""
from __future__ import annotations

import json
import sys
import urllib.request

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
BETA1 = 0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE
BETA2 = (BETA1 * BETA1) % P

CREATOR_TXS = {
    "2015_puzzle": "08389f34c98c606322740c0be6a7125d9860bb8d5cb182c02f98461e5fa6cd15",
    "2017_apr27": "6ab594998d443d39fde0a4a0fd4b5cf7e7b55d9c32ed8afc9b96c74105d0a1ab",
    "2017_redist": "5d45587cfd1d5b0fb826805541da7d94c61fe432259e68ee26f4a04544384164",
    "2019_fee": "d280648076097352ce414c0744bc5749af07fdd004165bd8dd1d4ef94fad35b3",
    "2019_setup": "7c432398c7631600af01695c9767eff109cbfae4f7ecccaff388043a474d4f1e",
    "2019_batch": "17e4e323cfbc68d7f0071cad09364e8193eedf8fefbcbd8a21b4b65717a4b3d3",
    "2021_13eab": "13eab260d303c940243362a7bb92198687fe0a548053380b517a128bb6f1a5ab",
    "2021_868ca": "868ca475c308648edea2df3a355fed19479b16dae2d063b083e229a858ca07cc",
    "2021_split": "25d78028453d0118828cbcd1b727b2088ba35e7d70e19bc42f94502af542e980",
    "2023_consol": "308fd7b9cad3526907739ead99ae1deaa233574a044c370f45030d4e292a2103",
    "2023_boost": "12f34b58b04dfb0233ce889f674781c0e0c7ba95482cca469125af41a78d13b3",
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


def ec_add(p1, p2):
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


def ec_neg(pt):
    return None if pt is None else (pt[0], (-pt[1]) % P)


def decompress_pk(pk: bytes):
    if len(pk) == 65 and pk[0] == 0x04:
        return int.from_bytes(pk[1:33], "big"), int.from_bytes(pk[33:65], "big")
    if len(pk) == 33 and pk[0] in (0x02, 0x03):
        x = int.from_bytes(pk[1:33], "big")
        y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
        if (y & 1) != (pk[0] & 1):
            y = P - y
        return (x, y)
    return None


def extract_sig_and_pk(vin: dict):
    der = pk = None
    if vin.get("scriptsig"):
        b = bytes.fromhex(vin["scriptsig"])
        if len(b) > 10:
            slen = b[0]
            der = b[1 : 1 + slen]
            if 1 + slen < len(b):
                pklen = b[1 + slen]
                pk = b[2 + slen : 2 + slen + pklen]
    elif vin.get("witness") and len(vin["witness"]) >= 2:
        der = bytes.fromhex(vin["witness"][0])
        pk = bytes.fromhex(vin["witness"][-1])
    if not der or len(der) < 8 or der[0] != 0x30 or der[2] != 0x02:
        return None
    r_len = der[3]
    r = int.from_bytes(der[4 : 4 + r_len], "big")
    s_pos = 4 + r_len
    s_len = der[s_pos + 1]
    s = int.from_bytes(der[s_pos + 2 : s_pos + 2 + s_len], "big")
    return r, s, pk


def main() -> int:
    sigs = []
    pubkeys = []
    puzzle_q = {}

    for label, tid in CREATOR_TXS.items():
        tx = fetch_tx(tid)
        for idx, vin in enumerate(tx["vin"]):
            addr = vin["prevout"]["scriptpubkey_address"]
            res = extract_sig_and_pk(vin)
            if not res:
                continue
            r, s, pk = res
            sigs.append((label, idx, addr, r, s))
            if pk:
                pt = decompress_pk(pk)
                if pt:
                    tag = f"{label}:vin[{idx}]"
                    if label == "2017_redist" and idx < 96:
                        puzzle_q[161 + idx] = pt
                        tag = f"Puzzle#{161 + idx}"
                    elif label == "2019_batch" and idx < 20:
                        puzzle_q[65 + idx * 5] = pt
                        tag = f"Puzzle#{65 + idx * 5}"
                    pubkeys.append((tag, addr, pt))

    print(f"Collected: {len(sigs)} ECDSA signatures | {len(pubkeys)} secp256k1 pubkeys | {len(puzzle_q)} puzzle pubkeys (#65..#256)")

    r_dups = len(sigs) - len({x[3] for x in sigs})
    s_dups = len(sigs) - len({x[4] for x in sigs})
    min_r = min(x[3].bit_length() for x in sigs)
    min_s = min(x[4].bit_length() for x in sigs)
    print(f"[1/4] Global (r, s) collisions : r_dups={r_dups}, s_dups={s_dups} (min_r={min_r}b, min_s={min_s}b)")

    x_map = {}
    glv_hits = 0
    for tag, addr, (x, _) in pubkeys:
        for x_eq in (x, (x * BETA1) % P, (x * BETA2) % P):
            if x_eq in x_map and x_map[x_eq] != addr:
                glv_hits += 1
        x_map[x] = addr
    print(f"[2/4] Cross-address GLV/pubkey : {glv_hits} hits")

    small_x = {}
    cur = (Gx, Gy)
    for k in range(1, 5001):
        small_x[cur[0]] = k
        cur = ec_add(cur, (Gx, Gy))

    lin_hits = 0
    for n in range(161, 256):
        q1, q2 = puzzle_q[n], puzzle_q[n + 1]
        for pt in (ec_add(q2, ec_neg(q1)), ec_add(q2, ec_neg(ec_add(q1, q1))), ec_add(q2, q1)):
            if pt and pt[0] in small_x:
                lin_hits += 1
    print(f"[3/4] #161..#256 small offsets : {lin_hits} hits (|k| <= 5000)")

    personal = [(t, a, pt) for t, a, pt in pubkeys if not t.startswith("Puzzle#")]
    pers_hits = 0
    for _, _, ppt in personal:
        for qpt in puzzle_q.values():
            diff = ec_add(qpt, ec_neg(ppt))
            if diff and diff[0] in small_x:
                pers_hits += 1
    print(f"[4/4] Personal vs Puzzle pairs : {pers_hits} hits ({len(personal)}x{len(puzzle_q)} = {len(personal)*len(puzzle_q)} pairs)")

    assert r_dups == 0 and s_dups == 0 and glv_hits == 0 and lin_hits == 0 and pers_hits == 0
    print("\nRESULT: PASS (Zero exploitable signature or EC key-relation vulnerabilities)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
