# Bitcoin Puzzle Creator Forensics (2012–2023)

**Cross-Era Cryptographic Nonce Recovery, Signer-Stack Evolution, and Cold-Storage Provenance of the 2015 Bitcoin Puzzle Transaction**

> **Bounded Scope:** This repository documents independently verified, fully reproducible on-chain and cryptographic forensics on the creator's 2012–2023 transactions. **It does not recover Puzzle #71 (or any unsolved puzzle), does not claim an exploitable key-recovery vulnerability, and does not identify any real-world individual.** Every claim below is verified by zero-dependency Python scripts against live blockchain data.

---

## Key Verified Findings

| # | Finding | Quantitative Proof | Script |
|---|---|---|---|
| **1** | **14/14 Exact 256-Bit Secret Nonce (`k`) Recovery (2019-06-01)** | All **14/14** solved creator inputs (`#65`–`#130`) in `17e4e323...3d3` match **plain RFC 6979 (`HMAC-SHA256`, `extra_entropy = ""`)** bit-for-bit ($p < 2^{-3580}$), with **no Low-R grinding** (`10/21` Low-R) 8 months *after* Bitcoin Core 0.17 enabled mandatory Low-R grinding — contrasting with the Puzzle #70 solver 8 days later (`counter = 5` `libsecp256k1` Low-R grinding). | [`verify_2019_rfc6979_nonces.py`](scripts/verify_2019_rfc6979_nonces.py) |
| **2** | **Creator Signer-Stack Upgrade Window Sealed (`2019-06-01` → `2021-09-19`)** | `2017-07-11` (`5d45587c`): **97/97 Low-S** ($p = 2^{-97}$), **48/49 Low-R/High-R** · `2019-05..06`: **23/23 Low-S**, **10/23 Low-R** · `2021-09-19..2023-04-16`: **18/18 consecutive Low-R** ($p = 2^{-18} \approx 0.00038\%$), while keeping identical `v=2`, `locktime=0`, `seq=0xffffffff`, exact round fees, and `vout[0] = Puzzle #1`. | [`audit_2017_and_2023_sigs.py`](scripts/audit_2017_and_2023_sigs.py) |
| **3** | **Triple-Branch Shared 2012-12-16/17 Origin Linking 2017 Redistribution & 2023 872.2 BTC Boost** | Single TX `76d5f1ed...` (`2012-12-16`, 141.48 BTC) → `bdd1174c...` (`2012-12-17`, 100 BTC) split into: (a) `83.28 BTC` staged on **`2017-04-27 04:29 UTC`** (exact calendar day of `saatoshi_rising`'s sole Bitcointalk post) → `vin[96]` of 2017 Redistribution; (b) `16.72 BTC` dormant **10.3 years** → 2023 872.2 BTC Boost; (c) sibling `37.59 BTC` dormant **8.9 years** → 2023 872.2 BTC Boost. | [`trace_2012_2023_treasury.py`](scripts/trace_2012_2023_treasury.py) |
| **4** | **7/7 Uncompressed (`65B`) Cold-Storage Vault (Dec 2012 – Sep 2021)** | All **7/7** parent migration chains of the 2023 boost originated in one 5-week window (**2012-12-03 – 2013-01-11**), spending **65-byte uncompressed** keys — 9 months *after* Bitcoin-Qt v0.6 switched defaults to compressed (Mar 2012) — and continued emitting fresh uncompressed vault keys in 2017 (`1CENDvi...`) and 2021 (`1MRTWkx...`, `1AR1Zk6...`). Strong structural fit for **Armory** or **Electrum 1.x** cold storage. | [`trace_2012_2023_treasury.py`](scripts/trace_2012_2023_treasury.py) |
| **5** | **2015 Funding Address `173ujrh...` Hot-Wallet Revision** | `173ujrhEVGqaZvPHXLqwXiSmPVMo225cqT` shows **10,126 transactions** and **1,121,838.90 BTC** cumulative volume, revising prior single-owner Bitstamp sibling assumptions: `9b11b90a...1662` is best explained as an exchange/service batched withdrawal rather than the puzzle creator depositing 100 BTC to Bitstamp. | [`trace_2012_2023_treasury.py`](scripts/trace_2012_2023_treasury.py) |
| **6** | **Creator UTC Circadian Fingerprint (18 Confirmed TXs, 2015–2023)** | **12/18 (66.7%)** fall inside **`02:00–07:59 UTC`** (uniform expectation 25%, fixed-window $p = 0.000231$, peaking at `04:00 UTC`), with **0/18** in `20:00–01:59 UTC` across 8 years. | [`analyze_utc_circadian_rhythm.py`](scripts/analyze_utc_circadian_rhythm.py) |
| **7** | **Negative Security Proof Across 140 Creator Signatures & 116 Puzzle Public Keys (`#65`–`#256`)** | Zero cross-era `(r, s)` collisions, zero GLV endomorphism relations ($x, \beta x, \beta^2 x$), zero consecutive small linear offsets ($|k| \le 5000$), and zero personal-vs-puzzle key offsets across 2,784 tested pairs. | [`audit_cross_era_ec_and_sigs.py`](scripts/audit_cross_era_ec_and_sigs.py) |

---

## Quick Reproduction (Zero Dependencies)

Requires **Python 3.10+** and internet access (queries `blockstream.info` with `mempool.space` fallback). No third-party packages are needed.

```bash
python3 scripts/verify_2019_rfc6979_nonces.py
python3 scripts/audit_2017_and_2023_sigs.py
python3 scripts/trace_2012_2023_treasury.py
python3 scripts/analyze_utc_circadian_rhythm.py
python3 scripts/audit_cross_era_ec_and_sigs.py
```

Every script finishes with `RESULT: PASS` when all on-chain assertions hold.

---

## Documentation

- [`FINDINGS_DOSSIER.md`](FINDINGS_DOSSIER.md) — Full transaction tables, exact TXIDs, block heights, UTC timestamps, cryptographic proofs, and 2012–2023 creator timeline.
- [`METHODOLOGY_AND_BOUNDS.md`](METHODOLOGY_AND_BOUNDS.md) — Evidence grading (`Verified` / `Inferred` / `Not Claimed`), explicit non-claims, and ethical research boundaries.

---

## Companion Repository

This study extends and closes open verification items (`PUBKEY_FINGERPRINT.md` Section D, `WALLET_BUILDER_COMPARISON.md` Nonce/RFC 6979 audit, and `FUNDING_SIBLING_CLUSTER.md`) from the companion historical dossier: [`lutfiEmre/bitcoin-puzzle-71-research`](https://github.com/lutfiEmre/bitcoin-puzzle-71-research).

## License & Ethics

Released under the [MIT License](LICENSE). Published strictly for cryptographic, historical, and blockchain forensic research — no key-hunting automation, no sweeping tools, and no claims against third-party wallets.
