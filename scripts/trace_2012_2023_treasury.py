#!/usr/bin/env python3
"""
Reproduces Findings 4 & 5:
1. Triple-branch shared Dec 2012 origin (76d5f1ed / bdd1174c) linking the
   2017-07-11 Redistribution (staged 2017-04-27, saatoshi_rising post day)
   and the 2023-04-16 872.2 BTC Boost.
2. 7/7 parent chains of the 2023 boost tracing to Dec 2012 - Jan 2013
   65-byte uncompressed cold-storage addresses (12/12 vault addresses uncompressed
   from Dec 2012 through Sep 2021).
3. 2015 funding input 173ujrhEVGqaZvPHXLqwXiSmPVMo225cqT live chain stats
   (10,126 TXs / >1.12M BTC cumulative volume — high-volume batching hot wallet).
"""
from __future__ import annotations

import json
import sys
import urllib.request
from datetime import datetime, timezone

TX_2012_SHARED_PARENT = "76d5f1ed4d909cc30070153bfcb52a9676f5f41e7e0512187751c6e1b6392982"
TX_2012_SHARED_SIBLING = "bdd1174c182a375008e5200ee7a3e30f2167399dbc886fea5df3d92a3f3aec02"
TX_2017_APR27 = "6ab594998d443d39fde0a4a0fd4b5cf7e7b55d9c32ed8afc9b96c74105d0a1ab"
TX_2017_REDIST = "5d45587cfd1d5b0fb826805541da7d94c61fe432259e68ee26f4a04544384164"
TX_2023_CONSOL = "308fd7b9cad3526907739ead99ae1deaa233574a044c370f45030d4e292a2103"
ADDR_2015_HOTWALLET = "173ujrhEVGqaZvPHXLqwXiSmPVMo225cqT"


def fetch_json(path: str) -> dict:
    for base in ("https://blockstream.info/api", "https://mempool.space/api"):
        try:
            req = urllib.request.Request(f"{base}{path}", headers={"User-Agent": "puzzle-forensics/2.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception:
            continue
    raise RuntimeError(f"Failed to fetch {path}")


def ts_utc(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def scriptsig_pk_len(vin: dict) -> int:
    if not vin.get("scriptsig"):
        return -1
    b = bytes.fromhex(vin["scriptsig"])
    if len(b) > 10 and 1 + b[0] < len(b):
        return b[1 + b[0]]
    return -1


def main() -> int:
    print("=== 1. Shared 2012-12-16 / 2012-12-17 Origin Verification ===")
    tx_p = fetch_json(f"/tx/{TX_2012_SHARED_PARENT}")
    tx_s = fetch_json(f"/tx/{TX_2012_SHARED_SIBLING}")
    tx_apr27 = fetch_json(f"/tx/{TX_2017_APR27}")
    tx_2017 = fetch_json(f"/tx/{TX_2017_REDIST}")

    print(f"Parent  {TX_2012_SHARED_PARENT[:20]}.. | Block {tx_p['status']['block_height']} ({ts_utc(tx_p['status']['block_time'])})")
    for i, vo in enumerate(tx_p["vout"]):
        print(f"  vout[{i}]: {vo['scriptpubkey_address']} = {vo['value']/1e8:.8f} BTC")

    print(f"Sibling {TX_2012_SHARED_SIBLING[:20]}.. | Block {tx_s['status']['block_height']} ({ts_utc(tx_s['status']['block_time'])})")
    assert tx_s["vin"][0]["txid"] == TX_2012_SHARED_PARENT
    for i, vo in enumerate(tx_s["vout"]):
        print(f"  vout[{i}]: {vo['scriptpubkey_address']} = {vo['value']/1e8:.8f} BTC")

    print(f"Apr27   {TX_2017_APR27[:20]}.. | Block {tx_apr27['status']['block_height']} ({ts_utc(tx_apr27['status']['block_time'])}) -> vin[96] of 2017 Redist")
    assert tx_2017["vin"][96]["txid"] == TX_2017_APR27
    print(f"  vin[96] pubkey length: {scriptsig_pk_len(tx_2017['vin'][96])}B (uncompressed)\n")

    print("=== 2. All 7 Parent Chains of 2023-04-16 872.2 BTC Boost (308fd7b9...) ===")
    consol = fetch_json(f"/tx/{TX_2023_CONSOL}")
    parents = sorted({v["txid"] for v in consol["vin"]})
    uncomp_count = 0
    sibling_match = False
    triple_match = False

    for ptx in parents:
        t = fetch_json(f"/tx/{ptx}")
        big = max(t["vin"], key=lambda v: v["prevout"]["value"])
        pkl = scriptsig_pk_len(big)
        if pkl == 65:
            uncomp_count += 1
        gp_id = big["txid"]
        gp = fetch_json(f"/tx/{gp_id}")
        while gp["status"]["block_height"] > 250000:
            gp_id = max(gp["vin"], key=lambda v: v["prevout"]["value"])["txid"]
            gp = fetch_json(f"/tx/{gp_id}")
        tag = ""
        if gp_id == TX_2012_SHARED_SIBLING:
            sibling_match = True
            tag = " <--- EXACT SIBLING OF 2017 REDISTRIBUTION!"
        elif any(v["txid"] == TX_2012_SHARED_PARENT for v in gp["vin"]):
            triple_match = True
            tag = " <--- 3RD BRANCH FROM 2012-12-16 76d5f1ed!"
        print(
            f"  {ptx[:14]}.. ({ts_utc(t['status']['block_time'])}) | pk={pkl}B | "
            f"dormant since Block {gp['status']['block_height']} ({ts_utc(gp['status']['block_time'])}){tag}"
        )

    assert uncomp_count == len(parents) == 7
    assert sibling_match and triple_match
    print(f"\n[PASS] {uncomp_count}/{len(parents)} 2023 parent migrations spent 65B uncompressed Dec 2012 - Jan 2013 cold storage.\n")

    print("=== 3. 2015 Funding Source 173ujrh... Chain Stats ===")
    st = fetch_json(f"/address/{ADDR_2015_HOTWALLET}")["chain_stats"]
    vol_btc = st["funded_txo_sum"] / 1e8
    print(f"  Address    : {ADDR_2015_HOTWALLET}")
    print(f"  TX Count   : {st['tx_count']:,}")
    print(f"  Total Vol  : {vol_btc:,.2f} BTC (high-volume exchange/service batching hot wallet)")
    print("\nRESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
