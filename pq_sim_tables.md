### Table 1 - Single-sig 1-in-2-out spend (d = 1/4)

| Scheme | Input witness (B) | Tx vsize (vB) | Input vs Taproot | Max TPS | 10% dust @10 | 10% dust @50 | 10% dust @150 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Taproot key-path (baseline) | 66 | 154 | 1.0x | 10.82 | 0.0002 | 0.0008 | 0.0023 |
| SHRINCS Delving (q=1, 32B pk) | 397 | 237 | 2.4x | 7.04 | 0.0002 | 0.0012 | 0.0036 |
| SHRINCS BIP (q=1, 48B pk) | 637 | 297 | 3.5x | 5.62 | 0.0003 | 0.0015 | 0.0045 |
| Rubin hybrid (low) | 1,041 | 398 | 5.2x | 4.19 | 0.0004 | 0.0020 | 0.0060 |
| Rubin hybrid (high) | 1,553 | 526 | 7.5x | 3.17 | 0.0005 | 0.0026 | 0.0079 |
| Falcon-512 (FN-DSA) | 1,608 | 540 | 7.7x | 3.09 | 0.0005 | 0.0027 | 0.0081 |
| ML-DSA-44 | 3,777 | 1,082 | 17.1x | 1.54 | 0.0011 | 0.0054 | 0.0162 |
| SPHINCS+ 2^40 (ePrint 2203) | 4,109 | 1,165 | 18.6x | 1.43 | 0.0012 | 0.0058 | 0.0175 |
| SHRINCS BIP fallback | 5,866 | 1,604 | 26.2x | 1.04 | 0.0016 | 0.0080 | 0.0241 |
| SLH-DSA-128s | 7,929 | 2,120 | 35.2x | 0.79 | 0.0021 | 0.0106 | 0.0318 |

### Table 2 - 2-of-3 multisig (inheritance) 1-in-2-out spend (d = 1/4)

| Setup | Input witness (B) | Tx vsize (vB) | 10% dust @10 | 10% dust @50 | 10% dust @150 | 50% dust @150 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Taproot script-path 2-of-3 (baseline) | 271 | 206 | 0.0002 | 0.0010 | 0.0031 | 0.0006 |
| SHRINCS Delving, both stateful (324B, 32B pk) | 795 | 337 | 0.0003 | 0.0017 | 0.0051 | 0.0010 |
| SHRINCS BIP, both stateful (548B, 48B pk) | 1,291 | 461 | 0.0005 | 0.0023 | 0.0069 | 0.0014 |
| SHRINCS BIP, 1 heir from seed (548B + 5777B) | 6,520 | 1,768 | 0.0018 | 0.0088 | 0.0265 | 0.0053 |
| SHRINCS BIP, both heirs from seed (2x 5777B) | 11,749 | 3,075 | 0.0031 | 0.0154 | 0.0461 | 0.0092 |
| SPHINCS+ 2^40 (ePrint 2203, stateless) | 8,219 | 2,193 | 0.0022 | 0.0110 | 0.0329 | 0.0066 |
| Rubin hybrid (low) | 2,083 | 659 | 0.0007 | 0.0033 | 0.0099 | 0.0020 |
| Rubin hybrid (high) | 3,107 | 915 | 0.0009 | 0.0046 | 0.0137 | 0.0027 |
| Falcon-512 (FN-DSA) | 4,082 | 1,158 | 0.0012 | 0.0058 | 0.0174 | 0.0035 |
| ML-DSA-44 | 8,835 | 2,347 | 0.0023 | 0.0117 | 0.0352 | 0.0070 |
| SLH-DSA-128s | 15,859 | 4,103 | 0.0041 | 0.0205 | 0.0615 | 0.0123 |

### Table 3 - Max per-input witness (B) that fits a given spend-fee budget (1-in-2-out, d = 1/4)

| Fee rate | 10,000 sat (= 0.001 BTC @ 10%) | 50,000 sat (= 0.005 BTC @ 10%) | 100,000 sat (= 0.01 BTC @ 10%) | 1,000,000 sat (= 0.1 BTC @ 10%) |
| ---: | ---: | ---: | ---: | ---: |
| 2 sat/vB | 19,450 | 99,450 | 199,450 | 1,999,450 |
| 10 sat/vB | 3,450 | 19,450 | 39,450 | 399,450 |
| 50 sat/vB | 250 | 3,450 | 7,450 | 79,450 |
| 150 sat/vB | impossible | 782 | 2,114 | 26,114 |

### Table 4 - Hypothetical deeper witness discount (NOT soft-fork compatible without an extension block)

| Scheme | d | Tx vsize (vB) | Max TPS | Raw MB/block | GB/yr at full blocks | 10% dust @150 |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| Falcon-512 (FN-DSA) | 1/4 | 540 | 3.09 | 3.24 | 170.1 | 0.0081 |
| Falcon-512 (FN-DSA) | 1/8 | 339 | 4.93 | 5.16 | 271.4 | 0.0051 |
| Falcon-512 (FN-DSA) | 1/16 | 238 | 7.01 | 7.35 | 386.4 | 0.0036 |
| ML-DSA-44 | 1/4 | 1,082 | 1.54 | 3.62 | 190.2 | 0.0162 |
| ML-DSA-44 | 1/8 | 610 | 2.73 | 6.43 | 337.8 | 0.0092 |
| ML-DSA-44 | 1/16 | 374 | 4.46 | 10.49 | 551.4 | 0.0056 |
| SHRINCS BIP fallback | 1/4 | 1,604 | 1.04 | 3.74 | 196.6 | 0.0241 |
| SHRINCS BIP fallback | 1/8 | 871 | 1.91 | 6.89 | 362.3 | 0.0131 |
| SHRINCS BIP fallback | 1/16 | 504 | 3.31 | 11.92 | 626.5 | 0.0076 |
| SLH-DSA-128s | 1/4 | 2,120 | 0.79 | 3.8 | 199.7 | 0.0318 |
| SLH-DSA-128s | 1/8 | 1,129 | 1.48 | 7.15 | 375.7 | 0.0169 |
| SLH-DSA-128s | 1/16 | 633 | 2.63 | 12.75 | 670.0 | 0.0095 |

Note: at d = 1/4 raw block size can never exceed 4 MB, i.e. <= 210 GB/yr regardless of scheme.
