# Methodology, Evidence Bounds & Ethics

## Evidence Grading

| Tag | Meaning |
|---|---|
| **Verified** | Programmatically reproduced from raw on-chain transaction data or exact secp256k1 / RFC 6979 mathematics (`RESULT: PASS`). |
| **Inferred** | Statistically or historically supported interpretation of verified facts (with explicit probabilities and caveats). |
| **Not Claimed** | Explicitly outside what current evidence can establish. |

---

## What This Repository Does **Not** Claim

1. **No Puzzle #71 (or #135–#160) solution or shortcut:** On the contrary, our 14/14 plain RFC 6979 proof and 140-signature / 116-pubkey security audit close off ECDSA nonce-bias (HNP/lattice) and simple elliptic-curve relation attacks on the creator's revealed signatures.
2. **No real-world identity or geographic attribution:** The 18-transaction UTC circadian clustering (`02:00–07:59 UTC`) rules out uniform timing, but multiple timezones (e.g., daytime East Asia, early-morning/evening Eastern Europe, or evening North America) are compatible with the same window.
3. **No certainty on the Puzzle `K[i]` source wallet:** While the creator's personal cold-storage vault (2012–2021) is 100% uncompressed (`65B`) — consistent with Armory or Electrum 1.x — the creator's personal cold vault need not be the same deterministic wallet that generated the masked Puzzle `K[i] → T → P[i]` keys.
4. **No exchange customer attribution:** Identifying `173ujrh...` (1.12M BTC volume) as a high-volume batching hot wallet prevents false attribution of sibling withdrawal outputs (such as the 100 BTC Bitstamp P2SH output) to the puzzle creator.

---

## Ethical Boundaries

- Only **publicly solved** Bitcoin Puzzle private keys (`#65`–`#130`, all previously swept years ago) are used to verify the creator's 2019 RFC 6979 signing algorithm.
- All other analysis uses strictly public Bitcoin blockchain transaction data.
- No brute-force scanners, weak-seed grinders, or wallet-sweeping code are included in this repository.
