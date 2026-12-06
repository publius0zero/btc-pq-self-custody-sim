# btc-pq-self-custody-sim (v0.2)

A zero-dependency (stdlib-only; `matplotlib` optional for plotting), byte-level Python simulator quantifying **post-migration spending fees**, **SHRINCS state-loss fallback costs in `2-of-3` inheritance**, **inverse witness budgets across fee regimes**, and **witness discount vs. consensus/storage boundaries** under Bitcoin's `4,000,000 WU` block weight limit.

![Post-Migration Self-Custody Tradeoff](pq_self_custody_tradeoff.png)

## Quick Start

```bash
python3 pq_migration_sim.py
```

Running the script executes built-in byte-level `self_test()` assertions and outputs:
- `pq_sim_tables.md` — Markdown tables for single-sig, `2-of-3` multisig (including static-seed restore), inverse witness budgets (`2–150 sat/vB`), and hypothetical discount sweeps (`1/4, 1/8, 1/16`);
- `pq_sim_results.json` — Full structured simulation output;
- `pq_self_custody_tradeoff.png` — Two-panel visualization (when `matplotlib` is installed).

## Repository Contents

```text
btc-pq-self-custody-sim/
├── pq_migration_sim.py          # Standalone byte-level simulator + self_test()
├── pq_sim_tables.md             # Generated Markdown benchmark tables
├── pq_sim_results.json          # Generated structured JSON output
├── pq_self_custody_tradeoff.png # Generated 2-panel tradeoff chart
├── README.md
├── LICENSE
└── .gitignore
```

## Key Findings (v0.2)

1. **Storage is already capped at `d = 1/4`; fees are the real binding constraint**: Under BIP-141 (`1 WU/B` witness), `4,000,000 WU` caps raw blocks at `4 MB` (`~210 GB/yr` decimal / `~196 GiB/yr`) regardless of PQ witness size. Deeper discounts (`1/8`, `1/16`) push annual growth to `338–670 GB/yr` *and* are **not soft-fork compatible** without an extension block hidden from unupgraded nodes.
2. **Witness budget is a fee-rate function, not a constant**: At `2–10 sat/vB`, every candidate scheme fits easily (`39.4–199.4 KB` budget for `0.01 BTC @ 10%`). At `150 sat/vB` (migration rush / quantum scare), the exact budget for `0.01 BTC @ 10%` tightens to **`2,114 B`** (`782 B` for `0.005 BTC @ 10%`).
3. **SHRINCS state-loss trap in inheritance/recovery**: While stateful SHRINCS ([`SHRINCS.md`](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md), `548 B` sig / `48 B` pk) takes only `297 vB` (`0.0045 BTC` 10% dust `@150`), restoring from a static paper seed loses state and triggers its `5,777 B` stateless fallback—jumping **`5.4×` to `1,604 vB`** (`0.0241 BTC` dust `@150`, larger than stateless ML-DSA-44's `1,082 vB`), and **`3,075 vB`** (`0.0461 BTC` dust `@150`) when two `2-of-3` heirs restore from seed.
4. **CISA cannot compress legacy pre-migration inputs in a soft fork**: Unupgraded nodes validate each legacy `P2PKH / P2WPKH / P2TR` input's signature individually; cross-input aggregation only compresses *post-migration* outputs created under a new witness/leaf version.

## Primary Sources

- **BIP-360 (P2MR)**: <https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki>
- **SHRINCS Delving Post (#2158)**: <https://delvingbitcoin.org/t/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/2158>
- **SHRINCS Draft BIP (`SHRINCS.md`)**: <https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md>
- **Kudinov & Nick ePrint 2025/2203**: <https://eprint.iacr.org/2025/2203>
- **Jeremy Rubin Hybrid WOTS Opcodes (Dec 2026)**: <https://x.com/JeremyRubin/status/2128538091883233774> (<https://stacker.news/items/1624961>)
- **Roasbeef zk-STARK BIP-32/86 Recovery**: <https://github.com/Roasbeef/bip32-pq-zkp>
- **Galaxy Research**: <https://www.galaxy.com/insights/research/> (Dec 2026 UTXO snapshot at block 978,754; baseline report: <https://www.galaxy.com/insights/research/bitcoin-is-rising-to-the-challenge-of-quantum-readiness/>)
- **Falcon-512 (FN-DSA)**: <https://falcon-sign.info/falcon.pdf>
- **NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA)**: <https://csrc.nist.gov/pubs/fips/204/final> | <https://csrc.nist.gov/pubs/fips/205/final>

## License

MIT
