# Bitcoin Puzzle Creator Forensics (2012–2023) — Complete Technical Dossier

**Date:** 2026-12-15  
**Verification Standard:** Every transaction hash, block height, signature property, and recovered nonce below was programmatically verified against the live Bitcoin blockchain (`blockstream.info` / `mempool.space` Esplora APIs) using the zero-dependency scripts in [`scripts/`](scripts/).

---

## 1. Exact 256-Bit Secret Nonce (`k`) Recovery on Creator's 2019-06-01 Batch TX

### Transaction Metadata (`Verified`)
- **Batch Sweep TXID:** `17e4e323cfbc68d7f0071cad09364e8193eedf8fefbcbd8a21b4b65717a4b3d3`
- **Block / Time:** `578732` · `2019-06-01 02:07:26 UTC`
- **Serialization:** `version = 2`, `locktime = 0`, `sequence = 0xffffffff`, `size = 3,142 B`, `fee = 269,000 sat`
- **Inputs (21):** `vin[0..19]` = Puzzle `#65, #70, #75, ..., #160` (`1,000 sat` each, `33B` compressed); `vin[20]` = creator fee input `1PvaqLqRAivje7CactLR55xQBYvBeaDrXN` (`250,000 sat`, `33B` compressed).
- **Output (1):** `vout[0]` = `1,000 sat` → Puzzle #1 (`1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`).
- **Setup TX (16 days earlier):** `7c432398c7631600af01695c9767eff109cbfae4f7ecccaff388043a474d4f1e` (`Block 576251`, `2019-05-16 04:25:45 UTC`, `v=2`, `locktime=0`, `seq=0xffffffff`) sent `1,000 sat` × 21 to Puzzle #1 (`vout[0]`) and `#65..#160` (`vout[1..20]`).
- **Common 2019 Operational Funding Split (19 days earlier):** `d280648076097352ce414c0744bc5749af07fdd004165bd8dd1d4ef94fad35b3` (`Block 575829`, `2019-05-13 11:26:37 UTC`, `v=2`, `locktime=0`, `High-R`) split `0.00368774 BTC` (received 16 min earlier from P2SH hot wallet `3JjPf13Rd8g6WAyvg8yiPnrsdjJt1NP4FC`) into `0.001 BTC` (`1BXPwx...` for `7c432398`) and `0.0025 BTC` (`1PvaqLq...` for `17e4e323`).

### Cryptographic Proof (`Verified` via `verify_2019_rfc6979_nonces.py`)
For all **14 solved multiple-of-5 puzzles** (`#65, #70, #75, #80, #85, #90, #95, #100, #105, #110, #115, #120, #125, #130`), we first asserted that `P2PKH_compressed(d_n * G)` equals the exact on-chain output `vout[n-1]` of the 2015 Puzzle TX (`08389f34...cd15`), then computed each input's legacy `SIGHASH_ALL` digest $z$ and recovered:

$$k = s^{-1}(z + r \cdot d) \pmod n$$

- **14 / 14** recovered secret nonces verified $(k \cdot G)_x \bmod n = r$.
- **14 / 14** matched **plain RFC 6979 (`HMAC-SHA256`, `extra_entropy = b""`)** bit-for-bit ($p < 2^{-3580}$).
- Across all 21 inputs of `17e4e323...`: **10 Low-R / 11 High-R**, **21 Low-S / 0 High-S**.
- **Control Contrast (`2019-06-09`, 8 days later):** Recovering the Puzzle #70 solver's nonce in `482232a3d21b7062d1aaf88a63466fd00eabcb248ae8b92aae82e4bb833afcd7` (`locktime = 579977`, `seq = 0xfffffffd`) yields an exact bit-for-bit match to **`libsecp256k1` Low-R Grinding (`counter = 5`)** (Bitcoin Core $\ge 0.17$).

**Takeaway:** Eight months after Bitcoin Core 0.17 introduced mandatory Low-R grinding (Oct 2018), the puzzle creator's signing pipeline still used plain RFC 6979 without Low-R grinding — and because all 14 recovered nonces are exact RFC 6979, the co-signed unsolved inputs `#135..#160` carry **zero nonce-bias or Hidden Number Problem (HNP) lattice leakage**.

---

## 2. Signer-Stack Evolution Across 2017 → 2019 → 2021–2023

Verified via [`scripts/audit_2017_and_2023_sigs.py`](scripts/audit_2017_and_2023_sigs.py):

| Era | Transactions Audited | Version / Locktime / Seq | Low-R / Total | Low-S / Total | Inference |
|---|---|---|---|---|---|
| **Dec 2012 – Jan 2013** | 7 ancestor chains (163 sigs) | `v=1 / 0 / 0xffffffff` | ~50% | `76 / 163` (`High-S` present) | Pre-0.9 OpenSSL random `k` |
| **Jul 2017** | `5d45587c...` (Redistribution) | `v=2 / 0 / 0xffffffff` | **48 / 97** (`49` High-R) | **97 / 97** ($p = 2^{-97}$) | Enforced Low-S, **no Low-R grinding** |
| **May – Jun 2019** | `d2806480`, `7c432398`, `17e4e323` | `v=2 / 0 / 0xffffffff` | **10 / 23** (`13` High-R) | **23 / 23** | **14/14 plain RFC 6979**, **no Low-R grinding** |
| **Sep 2021 – Apr 2023** | `13eab260`, `868ca475`, `25d78028`, `308fd7b9`, `12f34b58` | `v=2 / 0 / 0xffffffff` | **18 / 18** ($p = 2^{-18} \approx 0.00038\%$) | **18 / 18** | **Upgraded to Low-R grinding (`libsecp256k1` / Core $\ge 0.17$)** strictly between **`2019-06-01`** and **`2021-09-19`** |

Despite upgrading the underlying signing library between June 2019 and September 2021, the operator preserved the exact same custom raw-transaction builder traits across all 8 years (2015–2023): `locktime = 0`, `sequence = 0xffffffff` (never RBF, never anti-fee-sniping), exact round manual fees (`0.004`, `0.02`, `0.01 BTC`), ascending puzzle-index output ordering, and sending a marker output to **Puzzle #1 (`1BgGZ9...`)** as `vout[0]` in 2017, 2019, and 2023.

---

## 3. Triple-Branch Shared Dec 2012 Origin & Uncompressed Cold-Storage Vault

Verified via [`scripts/trace_2012_2023_treasury.py`](scripts/trace_2012_2023_treasury.py):

### A. Exact Shared Ancestor Linking 2017 Redistribution and 2023 872.2 BTC Boost
One single transaction from **December 16, 2012** (`76d5f1ed4d909cc30070153bfcb52a9676f5f41e7e0512187751c6e1b6392982`, Block `212440`, `20:31 UTC`, `141.4827 BTC`) spawned **three** separate creator treasury branches:

1. **Branch 1 (2017 Redistribution, `83.28 BTC`):** `76d5f1ed` → `bdd1174c...` (`2012-12-17 01:00 UTC`, Block `212455`, `vout[1]` → `19ULc5j...`, `65B` uncompressed) → dormant **4.3 years** → `2017-04-07` (`d903f95b...`) → **`2017-04-27 04:29:12 UTC` (`6ab59499...`, exact calendar day of `saatoshi_rising`'s Bitcointalk post `msg18687273`!)** → `vin[96]` (`1CENDvi...`, sole uncompressed input) of the `2017-07-11` Redistribution (`5d45587c...`).
2. **Branch 2 (2023 Boost Sibling, `16.72 BTC`):** `76d5f1ed` → `bdd1174c...` (`2012-12-17`, `vout[0]` → `1BW7PTr...`, `65B` uncompressed) → dormant **10.3 years** → `2023-04-12 03:26 UTC` (`8a18e873...`) → `2023-04-16` 872.2 BTC Boost (`12f34b58...`).
3. **Branch 3 (2023 Boost, `37.59 BTC`):** `76d5f1ed` → `2a7c10a0...` (`2013-01-11 22:03 UTC`, Block `216163`, `1NuG1rB...`, `65B` uncompressed) → dormant **8.9 years** → `2021-12-17` (`75f305a0...`) → `2023-04-16` 872.2 BTC Boost (`12f34b58...`).

### B. All 7/7 Parent Chains of the 2023 Boost Came From Dec 2012 – Jan 2013 Uncompressed Cold Storage
Every single one of the 7 parent migrations feeding `308fd7b9...` (`2023-04-16`, `872.2 BTC`) swept **65-byte uncompressed** keys dormant since a 5-week window (`2012-12-03` – `2013-01-11`), including `616.20 BTC` dormant since `2012-12-10` (`04763621...`). Notably, Bitcoin-Qt v0.6.0 switched default key generation to **33-byte compressed** in **March 2012** (9 months earlier), yet the creator's personal cold vault continued generating fresh 65-byte uncompressed keys in **Dec 2012, Apr 2017 (`14axvQP...`, `1CENDvi...`), and Sep 2021 (`1MRTWkx...`, `1AR1Zk6...`)** — a strong structural fit for **Armory** or **Electrum 1.x** cold-storage vaults.

### C. Revision to 2015 Funding Address `173ujrh...`
Live chain statistics for `173ujrhEVGqaZvPHXLqwXiSmPVMo225cqT` (input to the 2015 funding TX `9b11b90a...1662`) record **10,126 transactions** and **1,121,838.90 BTC** cumulative volume, rapidly peeling funds across consecutive blocks (`339030` → `339036` → `339043` → `339045`). This identifies `173ujrh...` as a major 2014–2015 **exchange/service batching hot wallet**, meaning the sibling 100 BTC Bitstamp P2SH output (`3NTKgo...`) in `9b11b90a...1662` should not be assumed to belong to the puzzle creator.

---

## 4. Creator UTC Circadian Fingerprint (18 Confirmed TXs, 2015–2023)

Verified via [`scripts/analyze_utc_circadian_rhythm.py`](scripts/analyze_utc_circadian_rhythm.py):
- **Peak 6-hour block (`02:00–07:59 UTC`):** **12 / 18 transactions (66.7%)** vs. 25.0% uniform expectation (fixed-window binomial $p = 0.000231$; even with conservative 24-hour scan correction, $p < 0.007$). Single peak hour: **`04:00 UTC`** (4 transactions across 2017, 2019, 2021, 2023).
- **Silent 6-hour block (`20:00–01:59 UTC`):** **0 / 18 transactions** across all 8 years.

---

## 5. Cross-Era Cryptographic Security Audit (Negative Result Proof)

Verified via [`scripts/audit_cross_era_ec_and_sigs.py`](scripts/audit_cross_era_ec_and_sigs.py) across **11 confirmed creator transactions (2015–2023, 140 signatures, 116 revealed puzzle public keys `#65`–`#256`, 24 creator personal public keys)** plus **163 upstream 2012–2013 signatures**:
- **ECDSA `(r, s)` collisions:** `0` across all eras (shortest `r = 248 bits`, `s = 247 bits`).
- **GLV endomorphism symmetries ($x, \beta x, \beta^2 x$) & cross-address pubkey reuse:** `0`.
- **Consecutive `#161`–`#256` small linear EC offsets ($Q_{n+1} - Q_n$, $Q_{n+1} - 2Q_n$, $Q_{n+1} + Q_n$ for $|k| \le 5000$):** `0`.
- **Personal creator pubkeys vs. Puzzle `#65`–`#256` (`2,784` pairs, $|k| \le 5000$):** `0`.

**Conclusion:** The creator's on-chain signing and key-handling operations exhibit zero exploitable ECDSA, nonce, or algebraic key-relation flaws.
