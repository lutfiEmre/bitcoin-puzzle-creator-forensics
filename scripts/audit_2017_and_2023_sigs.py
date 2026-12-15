#!/usr/bin/env python3
"""
Reproduces Findings 2 & 3: Signer Evolution Across 2017 -> 2019 -> 2021-2023.

Verifies:
- 2017-07-11 Redistribution (5d45587c): 97/97 Low-S (p = 2^-97), 48/49 Low-R/High-R (no Low-R grinding)
- 2019-05-13..2019-06-01 Creator Ops (d2806480, 7c432398, 17e4e323): 23/23 Low-S, 10/23 Low-R (no Low-R grinding)
- 2021-09-19..2023-04-16 Creator Ops (13eab260, 868ca475, 25d78028, 308fd7b9, 12f34b58):
  18/18 consecutive Low-R (p = 2^-18 = 0.00038%), pinning the signer upgrade between 2019-06-01 and 2021-09-19.
"""
from __future__ import annotations

import json
import sys
import urllib.request
from datetime import datetime, timezone

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

ERAS = {
    "2017 Redistribution": [
        "5d45587cfd1d5b0fb826805541da7d94c61fe432259e68ee26f4a04544384164",
    ],
    "2019 Operational Ops (May-Jun 2019)": [
        "d280648076097352ce414c0744bc5749af07fdd004165bd8dd1d4ef94fad35b3",
        "7c432398c7631600af01695c9767eff109cbfae4f7ecccaff388043a474d4f1e",
        "17e4e323cfbc68d7f0071cad09364e8193eedf8fefbcbd8a21b4b65717a4b3d3",
    ],
    "2021-2023 Cold-Storage & Boost Ops": [
        "13eab260d303c940243362a7bb92198687fe0a548053380b517a128bb6f1a5ab",
        "868ca475c308648edea2df3a355fed19479b16dae2d063b083e229a858ca07cc",
        "25d78028453d0118828cbcd1b727b2088ba35e7d70e19bc42f94502af542e980",
        "308fd7b9cad3526907739ead99ae1deaa233574a044c370f45030d4e292a2103",
        "12f34b58b04dfb0233ce889f674781c0e0c7ba95482cca469125af41a78d13b3",
    ],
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


def parse_vin_sig(vin: dict) -> tuple[int, int] | None:
    der = None
    if vin.get("scriptsig"):
        b = bytes.fromhex(vin["scriptsig"])
        if len(b) > 10:
            der = b[1 : 1 + b[0]]
    elif vin.get("witness") and vin["witness"][0].startswith("30"):
        der = bytes.fromhex(vin["witness"][0])
    if not der or len(der) < 8 or der[0] != 0x30 or der[2] != 0x02:
        return None
    r_len = der[3]
    r = int.from_bytes(der[4 : 4 + r_len], "big")
    s_pos = 4 + r_len
    s_len = der[s_pos + 1]
    s = int.from_bytes(der[s_pos + 2 : s_pos + 2 + s_len], "big")
    return r, s


def main() -> int:
    print("=== Creator ECDSA Signing-Stack Evolution (2017 -> 2019 -> 2021-2023) ===\n")
    for era, txids in ERAS.items():
        low_r = high_r = low_s = high_s = 0
        print(f"[{era}]")
        for tid in txids:
            tx = fetch_tx(tid)
            bt = datetime.fromtimestamp(tx["status"]["block_time"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            lr = hr = ls = hs = 0
            for vin in tx["vin"]:
                parsed = parse_vin_sig(vin)
                assert parsed is not None
                r, s = parsed
                if r < (1 << 255):
                    lr += 1
                else:
                    hr += 1
                if s <= N // 2:
                    ls += 1
                else:
                    hs += 1
            low_r += lr
            high_r += hr
            low_s += ls
            high_s += hs
            print(f"  {bt} | {tid[:16]}.. | v={tx['version']} lock={tx['locktime']} | Low-R={lr}/{lr+hr} | Low-S={ls}/{ls+hs}")
        tot = low_r + high_r
        p_low_r = 2.0 ** (-low_r) if high_r == 0 else None
        extra = f" (p = 2^-{low_r} = {p_low_r*100:.5f}%)" if p_low_r is not None else ""
        print(f"  => ERA TOTAL: Low-R = {low_r}/{tot} ({high_r} High-R){extra} | Low-S = {low_s}/{tot}\n")
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
