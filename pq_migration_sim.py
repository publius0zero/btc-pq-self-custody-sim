#!/usr/bin/env python3
"""
Bitcoin Post-Quantum Self-Custody & Witness Economics Simulator (v0.2)

Algorithm-agnostic, byte-level model of *post-migration* spending costs for
candidate post-quantum (PQ) signature schemes inside a BIP-360 (P2MR)-style
script-path spend, under Bitcoin's 4,000,000 WU block weight limit.

Changes vs v0.1 (audit log)
---------------------------
* Witness is now serialized explicitly (item count + CompactSize length
  prefixes + leaf script with push opcodes + control block) instead of a
  hand-tuned "overhead" constant.
* SHRINCS modelled across both published configurations: the initial Delving
  #2158 design (324 B q=1 sig, 32 B pk) and the SHRINCS.md draft BIP (548 B
  baseline stateful sig, 48 B pk, 5,777 B built-in stateless fallback when
  restoring from a static seed backup without signing state), alongside the
  standalone 4,036 B SPHINCS+ @ 2^40 variant from ePrint 2025/2203.
* Unsourced "Hybrid Hash ~1.2 KB" replaced by the two endpoints Jeremy Rubin
  reported (Dec 2026) for Schnorr + modified-WOTS hybrid authorization
  (968 B / 1,480 B, excluding Merkle proof) -- Merkle proof added here.
* vsize uses ceil(weight / 4) as in Bitcoin Core.
* Added low fee rates (2, 10 sat/vB) and an inverse solver: the maximum
  per-input witness a scheme may have for a given dust target and fee rate.
* Made explicit that under the current 1/4 witness discount the weight limit
  already caps raw block size at ~4 MB (~210 GB/yr), so storage is NOT the
  binding constraint at d = 1/4; the "red line" is purely a fee parameter.
* Deeper discounts (1/8, 1/16) flagged as hypothetical: they are not
  soft-fork compatible (old nodes count witness at 1 WU/B) unless the extra
  data is moved to an extension block invisible to old nodes.
* Removed hard-coded sandbox paths; outputs are written next to this script.
  matplotlib is optional.

Scheme byte sizes: see SCHEMES below. Please send corrections.
"""

import json
import math
import os

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------
# 1. Consensus / chain constants
# ---------------------------------------------------------------------------
MAX_BLOCK_WEIGHT = 4_000_000          # WU
BLOCKS_PER_YEAR = 52_560              # 144 * 365
SECONDS_PER_BLOCK = 600
SATS_PER_BTC = 100_000_000

# ---------------------------------------------------------------------------
# 2. Transaction template: 1-input, 2-output (payment + change) to P2MR/P2TR
#    version 4 | vin count 1 | outpoint 36 | scriptSig len 1 | sequence 4
#    vout count 1 | 2 x (value 8 + spk len 1 + spk 34) | locktime 4  = 137 B
# ---------------------------------------------------------------------------
BASE_NON_WITNESS_BYTES = 4 + 1 + (36 + 1 + 4) + 1 + 2 * (8 + 1 + 34) + 4
assert BASE_NON_WITNESS_BYTES == 137
SEGWIT_MARKER_FLAG = 2                 # counted at witness weight
NON_WITNESS_INPUT_BYTES = 36 + 1 + 4   # 41 B per extra input

P2MR_LEAF_DEPTH = 1                    # 2-leaf tree (e.g. main + recovery leaf; single-leaf P2MR uses depth=0 -> 1 B control block)


def compact_size(n: int) -> int:
    return 1 if n < 253 else 3 if n <= 0xFFFF else 5


def push_overhead(n: int) -> int:
    """Script push opcode bytes needed to push n bytes."""
    if n <= 75:
        return 1
    if n <= 255:
        return 2                       # OP_PUSHDATA1
    if n <= 0xFFFF:
        return 3                       # OP_PUSHDATA2
    return 5


def witness_size(items) -> int:
    """Serialized witness of ONE input: item count + (len prefix + item)."""
    return compact_size(len(items)) + sum(compact_size(n) + n for n in items)


def p2mr_control_block(depth: int = P2MR_LEAF_DEPTH) -> int:
    # BIP-360: no internal key -> 1 control byte + 32 B per Merkle level
    return 1 + 32 * depth


def single_sig_witness(sig: int, pk: int, depth: int = P2MR_LEAF_DEPTH) -> int:
    leaf = push_overhead(pk) + pk + 1                     # <pk> OP_CHECKSIG*
    return witness_size([sig, leaf, p2mr_control_block(depth)])


def multisig_2of3_witness(sigs, pk: int, depth: int = P2MR_LEAF_DEPTH) -> int:
    """CHECKSIGADD-style 2-of-3: two signatures + one empty item."""
    assert len(sigs) == 2
    leaf = 3 * (push_overhead(pk) + pk) + 3 + 2           # 3 checks + OP_2 OP_NUMEQUAL
    return witness_size([sigs[0], sigs[1], 0, leaf, p2mr_control_block(depth)])


# Taproot baselines (BIP-341/342)
TAPROOT_KEYPATH_WITNESS = witness_size([64])                       # 66 B
_tap_leaf = 3 * (1 + 32) + 3 + 2                                   # 104 B
TAPROOT_2OF3_WITNESS = witness_size([64, 64, 0, _tap_leaf, 33])    # 271 B

# ---------------------------------------------------------------------------
# 3. Candidate schemes  (sig bytes, pk bytes in leaf script)
# Primary sources:
# - Kudinov & Nick, Delving Bitcoin #2158 (initial 32B pk, 324B q=1 stateful):
#   https://delvingbitcoin.org/t/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/2158
# - SHRINCS draft BIP spec (48B pk, 548..4619B stateful, 5777B stateless fallback):
#   https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md
# - Kudinov & Nick, IACR ePrint 2025/2203 (4036B standalone SPHINCS+ @ 2^40 bound):
#   https://eprint.iacr.org/2025/2203
# - Jeremy Rubin, Dec 3 2026 (Schnorr + mod-WOTS opcodes, 968B / 1480B excl. Merkle):
#   https://x.com/JeremyRubin/status/2128538091883233774
# - NIST FIPS 204 (ML-DSA-44) & FIPS 205 (SLH-DSA-128s); Falcon spec (FN-DSA-512)
# ---------------------------------------------------------------------------
SHRINCS_DELVING_Q1 = 324       # Delving #2158 initial configuration (32 B pk, q = 1)
SHRINCS_BIP_Q1 = 548           # SHRINCS/shrincs-bip SHRINCS.md baseline stateful (48 B pk)
SHRINCS_BIP_PK = 48            # SHRINCS/shrincs-bip SHRINCS.md unified public key
SHRINCS_BIP_FALLBACK = 5_777   # SHRINCS/shrincs-bip SHRINCS.md built-in stateless fallback
EPRINT_SPHINCS_2P40 = 4_036    # ePrint 2025/2203 standalone optimized SPHINCS+ (2^40 bound)
HYBRID_LOW, HYBRID_HIGH = 968, 1_480   # Rubin, Dec 2026, excl. Merkle proof

SCHEMES = {
    # name: (sig_bytes, pk_bytes, note)
    "SHRINCS Delving (q=1, 32B pk)": (SHRINCS_DELVING_Q1, 32, "Delving #2158 initial stateful"),
    "SHRINCS BIP (q=1, 48B pk)":     (SHRINCS_BIP_Q1, SHRINCS_BIP_PK, "SHRINCS.md draft BIP stateful"),
    # Rubin's figures may already include the 32 B Schnorr key; adding it again is conservative.
    "Rubin hybrid (low)":            (HYBRID_LOW, 32, "Schnorr + mod. WOTS, opcode-built"),
    "Rubin hybrid (high)":           (HYBRID_HIGH, 32, "Schnorr + mod. WOTS, opcode-built"),
    "Falcon-512 (FN-DSA)":           (666, 897, "lattice; FP arithmetic on HW wallets"),
    "ML-DSA-44":                     (2_420, 1_312, "lattice, NIST FIPS 204"),
    "SPHINCS+ 2^40 (ePrint 2203)":   (EPRINT_SPHINCS_2P40, 32, "standalone stateless, 2^40 sig cap"),
    "SHRINCS BIP fallback":          (SHRINCS_BIP_FALLBACK, SHRINCS_BIP_PK, "state lost / seed restore (SHRINCS.md)"),
    "SLH-DSA-128s":                  (7_856, 32, "hash-based stateless, NIST FIPS 205"),
}

FEE_RATES = [2, 10, 50, 150]           # sat/vB
DISCOUNTS = [4, 8, 16]                 # witness counted at 4/d WU per byte


# ---------------------------------------------------------------------------
# 4. Core metrics
# ---------------------------------------------------------------------------
def tx_metrics(input_witness: int, d: int = 4) -> dict:
    total_wit = input_witness + SEGWIT_MARKER_FLAG
    weight = 4 * BASE_NON_WITNESS_BYTES + (4.0 / d) * total_wit
    vsize = math.ceil(weight / 4)
    raw = BASE_NON_WITNESS_BYTES + total_wit
    tx_per_block = MAX_BLOCK_WEIGHT // weight
    raw_mb = tx_per_block * raw / 1e6
    return {
        "input_witness_B": input_witness,
        "weight_WU": weight,
        "vsize_vB": vsize,
        "input_vB": round(NON_WITNESS_INPUT_BYTES + input_witness / d, 1),
        "tps": round(tx_per_block / SECONDS_PER_BLOCK, 2),
        "raw_MB_per_block": round(raw_mb, 2),
        "GB_per_year": round(raw_mb * BLOCKS_PER_YEAR / 1000, 1),
    }


def dust_btc(vsize: int, feerate: float, ratio: float) -> float:
    """Smallest UTXO (BTC) whose one-input spend costs <= ratio of its value."""
    return vsize * feerate / ratio / SATS_PER_BTC


def max_input_witness_for_budget(fee_budget_sat: float, feerate: float) -> float:
    """Inverse: largest per-input witness whose 1-in-2-out spend fits the fee budget (d=1/4).
    Only the product utxo_value * ratio matters, e.g. 0.01 BTC @ 10% == 0.1 BTC @ 1%."""
    budget_vb = math.floor(fee_budget_sat / feerate)   # vsize is an integer (ceil of weight/4)
    return 4 * (budget_vb - BASE_NON_WITNESS_BYTES) - SEGWIT_MARKER_FLAG


def max_input_witness(utxo_btc: float, feerate: float, ratio: float) -> float:
    return max_input_witness_for_budget(ratio * utxo_btc * SATS_PER_BTC, feerate)


def fmt_btc(x: float) -> str:
    return f"{x:.4f}" if x >= 0.0001 else f"{x:.6f}"


# ---------------------------------------------------------------------------
# 5. Run
# ---------------------------------------------------------------------------
def self_test():
    """Hand-checked anchors (see docstring of each value)."""
    t = tx_metrics(TAPROOT_KEYPATH_WITNESS)
    assert TAPROOT_KEYPATH_WITNESS == 66                 # 1 + (1 + 64)
    assert t["vsize_vB"] == 154 and t["tps"] == 10.82    # canonical P2TR 1-in-2-out; Galaxy ~10.8 TPS
    assert TAPROOT_2OF3_WITNESS == 271
    # SHRINCS Delving q=1: 1 + (3+324) + (1 + 1+32+1) + (1 + 33) = 397
    assert single_sig_witness(324, 32) == 397
    # SHRINCS BIP draft q=1: 1 + (3+548) + (1 + 1+48+1) + (1 + 33) = 637 (3.5x Taproot input vB)
    assert single_sig_witness(548, 48) == 637
    assert round(tx_metrics(637)["input_vB"] / t["input_vB"], 1) == 3.5
    # ML-DSA-44: 1 + (3+2420) + (3 + 3+1312+1) + (1+33) = 3777
    assert single_sig_witness(2420, 1312) == 3777
    # SLH-DSA-128s full-block throughput ~0.8 TPS (Galaxy Research, Dec 2026)
    assert abs(tx_metrics(single_sig_witness(7856, 32))["tps"] - 0.8) < 0.05
    # inverse solver consistency: a witness exactly at budget costs <= budget
    w = int(max_input_witness_for_budget(100_000, 150))
    assert tx_metrics(w)["vsize_vB"] * 150 <= 100_000
    print("[self-test passed]\n")


def main():
    self_test()
    out = {"assumptions": {
        "base_non_witness_B": BASE_NON_WITNESS_BYTES,
        "p2mr_leaf_depth": P2MR_LEAF_DEPTH,
        "fee_rates": FEE_RATES,
        "note": "1-in-2-out template; whole-tx fee attributed to the single input",
    }}
    md = []

    # --- Table 1: single-sig -------------------------------------------------
    rows = [("Taproot key-path (baseline)", TAPROOT_KEYPATH_WITNESS, "today")]
    for name, (sig, pk, note) in SCHEMES.items():
        rows.append((name, single_sig_witness(sig, pk), note))
    tap_in_vb = tx_metrics(TAPROOT_KEYPATH_WITNESS)["input_vB"]

    md.append("### Table 1 - Single-sig 1-in-2-out spend (d = 1/4)\n")
    md.append("| Scheme | Input witness (B) | Tx vsize (vB) | Input vs Taproot | Max TPS | 10% dust @10 | 10% dust @50 | 10% dust @150 |")
    md.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    out["single_sig"] = {}
    for name, wit, note in rows:
        m = tx_metrics(wit)
        mul = m["input_vB"] / tap_in_vb
        d = {f: dust_btc(m["vsize_vB"], f, 0.10) for f in FEE_RATES}
        out["single_sig"][name] = {**m, "input_multiplier": round(mul, 2), "note": note,
                                   "dust10_btc": {str(f): round(v, 6) for f, v in d.items()},
                                   "dust50_150_btc": round(dust_btc(m["vsize_vB"], 150, 0.5), 6)}
        md.append(f"| {name} | {wit:,} | {m['vsize_vB']:,} | {mul:.1f}x | {m['tps']} | "
                  f"{fmt_btc(d[10])} | {fmt_btc(d[50])} | {fmt_btc(d[150])} |")

    # --- Table 2: 2-of-3 inheritance multisig --------------------------------
    ms_rows = [("Taproot script-path 2-of-3 (baseline)", TAPROOT_2OF3_WITNESS)]
    ms_rows += [
        ("SHRINCS Delving, both stateful (324B, 32B pk)", multisig_2of3_witness([SHRINCS_DELVING_Q1, SHRINCS_DELVING_Q1], 32)),
        ("SHRINCS BIP, both stateful (548B, 48B pk)", multisig_2of3_witness([SHRINCS_BIP_Q1, SHRINCS_BIP_Q1], SHRINCS_BIP_PK)),
        ("SHRINCS BIP, 1 heir from seed (548B + 5777B)", multisig_2of3_witness([SHRINCS_BIP_Q1, SHRINCS_BIP_FALLBACK], SHRINCS_BIP_PK)),
        ("SHRINCS BIP, both heirs from seed (2x 5777B)", multisig_2of3_witness([SHRINCS_BIP_FALLBACK, SHRINCS_BIP_FALLBACK], SHRINCS_BIP_PK)),
        ("SPHINCS+ 2^40 (ePrint 2203, stateless)", multisig_2of3_witness([EPRINT_SPHINCS_2P40, EPRINT_SPHINCS_2P40], 32)),
    ]
    for name in ["Rubin hybrid (low)", "Rubin hybrid (high)", "Falcon-512 (FN-DSA)", "ML-DSA-44", "SLH-DSA-128s"]:
        sig, pk, _ = SCHEMES[name]
        ms_rows.append((name, multisig_2of3_witness([sig, sig], pk)))

    md.append("\n### Table 2 - 2-of-3 multisig (inheritance) 1-in-2-out spend (d = 1/4)\n")
    md.append("| Setup | Input witness (B) | Tx vsize (vB) | 10% dust @10 | 10% dust @50 | 10% dust @150 | 50% dust @150 |")
    md.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
    out["multisig_2of3"] = {}
    for name, wit in ms_rows:
        m = tx_metrics(wit)
        d = {f: dust_btc(m["vsize_vB"], f, 0.10) for f in FEE_RATES}
        d50 = dust_btc(m["vsize_vB"], 150, 0.5)
        out["multisig_2of3"][name] = {**m, "dust10_btc": {str(f): round(v, 6) for f, v in d.items()},
                                      "dust50_150_btc": round(d50, 6)}
        md.append(f"| {name} | {wit:,} | {m['vsize_vB']:,} | {fmt_btc(d[10])} | {fmt_btc(d[50])} | "
                  f"{fmt_btc(d[150])} | {fmt_btc(d50)} |")

    # --- Table 3: inverse solver ---------------------------------------------
    md.append("\n### Table 3 - Max per-input witness (B) that fits a given spend-fee budget (1-in-2-out, d = 1/4)\n")
    budgets = [(10_000, "0.001 BTC @ 10%"), (50_000, "0.005 BTC @ 10%"),
               (100_000, "0.01 BTC @ 10%"), (1_000_000, "0.1 BTC @ 10%")]
    md.append("| Fee rate | " + " | ".join(f"{b:,} sat (= {lbl})" for b, lbl in budgets) + " |")
    md.append("| ---: |" + " ---: |" * len(budgets))
    out["max_witness"] = {}
    for f in FEE_RATES:
        vals = [max_input_witness_for_budget(b, f) for b, _ in budgets]
        out["max_witness"][str(f)] = {str(b): round(v) for (b, _), v in zip(budgets, vals)}
        md.append(f"| {f} sat/vB | " + " | ".join(
            ("impossible" if v < 0 else f"{v:,.0f}") for v in vals) + " |")

    # --- Table 4: discount sweep (hypothetical) ------------------------------
    md.append("\n### Table 4 - Hypothetical deeper witness discount (NOT soft-fork compatible without an extension block)\n")
    md.append("| Scheme | d | Tx vsize (vB) | Max TPS | Raw MB/block | GB/yr at full blocks | 10% dust @150 |")
    md.append("| :--- | :---: | ---: | ---: | ---: | ---: | ---: |")
    out["discount_sweep"] = {}
    for name in ["Falcon-512 (FN-DSA)", "ML-DSA-44", "SHRINCS BIP fallback", "SLH-DSA-128s"]:
        sig, pk, _ = SCHEMES[name]
        wit = single_sig_witness(sig, pk)
        out["discount_sweep"][name] = {}
        for dd in DISCOUNTS:
            m = tx_metrics(wit, dd)
            d150 = dust_btc(m["vsize_vB"], 150, 0.10)
            out["discount_sweep"][name][f"1/{dd}"] = {**m, "dust10_150_btc": round(d150, 6)}
            md.append(f"| {name} | 1/{dd} | {m['vsize_vB']:,} | {m['tps']} | {m['raw_MB_per_block']} | "
                      f"{m['GB_per_year']} | {fmt_btc(d150)} |")

    cap_gb = MAX_BLOCK_WEIGHT / 1e6 * BLOCKS_PER_YEAR / 1000
    cap_gib = (MAX_BLOCK_WEIGHT / (1024 ** 2)) * BLOCKS_PER_YEAR / 1024
    md.append(f"\nNote: at d = 1/4 raw block size can never exceed {MAX_BLOCK_WEIGHT/1e6:.0f} MB, "
              f"i.e. ~{cap_gb:.0f} GB/yr decimal (~{cap_gib:.0f} GiB/yr) regardless of scheme.")

    text = "\n".join(md)
    print(text)
    with open(os.path.join(HERE, "pq_sim_results.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    with open(os.path.join(HERE, "pq_sim_tables.md"), "w", encoding="utf-8") as fh:
        fh.write(text + "\n")

    plot(out)


# ---------------------------------------------------------------------------
# 6. Optional chart
# ---------------------------------------------------------------------------
def plot(out):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("\n[matplotlib not installed - chart skipped]")
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.8), dpi=160)

    # Panel A: 10% dust @150 sat/vB, single-sig vs 2-of-3
    ss = out["single_sig"]
    names = list(ss.keys())
    vals = [ss[n]["dust10_btc"]["150"] for n in names]
    ax1.barh(range(len(names)), vals, color="#2563eb")
    ax1.set_yticks(range(len(names)))
    ax1.set_yticklabels(names, fontsize=8)
    ax1.invert_yaxis()
    ax1.set_xlim(0, max(vals) * 1.18)
    ax1.axvline(0.01, color="#059669", ls="--", lw=1.3, label="0.01 BTC")
    ax1.set_xlabel("Smallest UTXO with fee <= 10% (BTC), 150 sat/vB, d=1/4", fontsize=9)
    ax1.set_title("A. Single-sig post-migration 10% fee-dust", fontsize=10, fontweight="bold")
    for i, v in enumerate(vals):
        ax1.text(v, i, f" {v:.4f}", va="center", fontsize=7)
    ax1.legend(fontsize=8)

    # Panel B: max witness vs fee rate
    fees = list(range(2, 301, 2))
    for budget, lbl, c in [(10_000, "10k sat budget (0.001 BTC @ 10%)", "#7c3aed"),
                           (100_000, "100k sat budget (0.01 BTC @ 10%)", "#dc2626"),
                           (1_000_000, "1M sat budget (0.1 BTC @ 10%)", "#0284c7")]:
        ys = [max(1, max_input_witness_for_budget(budget, f)) for f in fees]
        ax2.plot(fees, ys, color=c, lw=2, label=lbl)
    ref = {"SHRINCS BIP q=1": "SHRINCS BIP (q=1, 48B pk)", "Rubin hybrid hi": "Rubin hybrid (high)",
           "ML-DSA-44": "ML-DSA-44", "SHRINCS fallback": "SHRINCS BIP fallback",
           "SLH-DSA-128s": "SLH-DSA-128s"}
    for lbl, key in ref.items():
        w = ss[key]["input_witness_B"]
        ax2.axhline(w, color="#888", ls=":", lw=0.9)
        ax2.text(300, w, f" {lbl} ({w} B)", fontsize=7, va="center")
    ax2.set_yscale("log")
    ax2.set_xlim(0, 300)
    ax2.set_ylim(100, 200_000)
    ax2.set_xlabel("Fee rate (sat/vB)", fontsize=9)
    ax2.set_ylabel("Max per-input witness (B), log scale", fontsize=9)
    ax2.set_title("B. Witness budget is a fee-rate function, not a constant", fontsize=10, fontweight="bold")
    ax2.legend(fontsize=8, loc="upper right")
    ax2.grid(True, ls=":", alpha=0.5)

    plt.tight_layout()
    path = os.path.join(HERE, "pq_self_custody_tradeoff.png")
    plt.savefig(path)
    print(f"\nSaved chart to {path}")


if __name__ == "__main__":
    main()
