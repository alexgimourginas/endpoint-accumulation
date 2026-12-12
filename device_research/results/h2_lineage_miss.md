# Why lineage accumulation misses the ATLASv2 h2 attacks

Means over 5 seeds, additive fusion, evidence and thresholds exactly as in lineage_sensitivity. Lineage scores are computed in the attack capture (1x). Thresholds: budget 1: 203.3, budget 2: 203.3, budget 5: 101.6.

| Attack | Peak lineage | Peak / threshold B1 | Peak / threshold B2 | Peak / threshold B5 |
|---|---|---|---|---|
| h1-m1 | 134.1 | 0.66 | 0.66 | 1.32 |
| h1-m2 | 134.1 | 0.66 | 0.66 | 1.32 |
| h1-m3 | 134.1 | 0.66 | 0.66 | 1.32 |
| h1-m4 | 180.6 | 0.89 | 0.89 | 1.78 |
| h1-m5 | 253.2 | 1.25 | 1.25 | 2.49 |
| h1-m6 | 290.3 | 1.43 | 1.43 | 2.86 |
| h1-s1 | 114.9 | 0.57 | 0.57 | 1.13 |
| h1-s2 | 134.1 | 0.66 | 0.66 | 1.32 |
| h1-s3 | 250.0 | 1.23 | 1.23 | 2.46 |
| h1-s4 | 273.4 | 1.34 | 1.34 | 2.69 |
| h2-m1 | 84.8 | 0.42 | 0.42 | 0.83 |
| h2-m2 | 84.8 | 0.42 | 0.42 | 0.83 |
| h2-m3 | 68.1 | 0.34 | 0.34 | 0.67 |
| h2-m4 | 68.1 | 0.34 | 0.34 | 0.67 |
| h2-m5 | 68.1 | 0.34 | 0.34 | 0.67 |
| h2-m6 | 68.1 | 0.34 | 0.34 | 0.67 |

## h2-m1

| +s | Process | Lineage parent | Resolved parent (before root cut) | Link | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|---|---|
| 0 | explorer.exe | - | userinit.exe | guid | 0.0 | 0.0 | 3.1 | 3.1 | 3.1 |
| 28 | firefox.exe | - | explorer.exe | guid | 0.0 | 16.7 | 0.0 | 16.7 | 16.7 |
| 18660 | payload.exe | firefox.exe (attack) | firefox.exe | guid | 0.0 | 20.2 | 15.6 | 35.8 | 52.4 |
| 18660 | conhost.exe | csrss.exe | csrss.exe | pid | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 18661 | payload.exe | payload.exe (attack) | payload.exe | guid | 0.0 | 16.7 | 15.7 | 32.4 | 84.8 |

## h2-m2

| +s | Process | Lineage parent | Resolved parent (before root cut) | Link | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|---|---|
| 0 | explorer.exe | - | userinit.exe | guid | 0.0 | 19.1 | 3.1 | 22.2 | 22.2 |
| 26 | firefox.exe | - | explorer.exe | guid | 0.0 | 16.7 | 0.0 | 16.7 | 16.7 |
| 2778 | payload.exe | firefox.exe (attack) | firefox.exe | guid | 0.0 | 20.2 | 15.6 | 35.8 | 52.4 |
| 2778 | conhost.exe | csrss.exe | csrss.exe | pid | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 2780 | payload.exe | payload.exe (attack) | payload.exe | guid | 0.0 | 16.7 | 15.7 | 32.4 | 84.8 |

## h2-m3

| +s | Process | Lineage parent | Resolved parent (before root cut) | Link | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|---|---|
| 0 | firefox.exe | - | - | none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 18994 | payload.exe | firefox.exe (attack) | firefox.exe | guid | 0.0 | 20.2 | 15.6 | 35.8 | 35.8 |
| 18994 | conhost.exe | - | - | none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 18995 | payload.exe | payload.exe (attack) | payload.exe | guid | 0.0 | 16.7 | 15.7 | 32.4 | 68.1 |

## h2-m4

| +s | Process | Lineage parent | Resolved parent (before root cut) | Link | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|---|---|
| 0 | payload.exe | - | - | none | 0.0 | 20.2 | 15.6 | 35.8 | 35.8 |
| 0 | conhost.exe | - | - | none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 1 | payload.exe | payload.exe (attack) | payload.exe | guid | 0.0 | 16.7 | 15.7 | 32.4 | 68.1 |

## h2-m5

| +s | Process | Lineage parent | Resolved parent (before root cut) | Link | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|---|---|
| 0 | payload.exe | - | - | none | 0.0 | 20.2 | 15.6 | 35.8 | 35.8 |
| 0 | conhost.exe | - | - | none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 1 | payload.exe | payload.exe (attack) | payload.exe | guid | 0.0 | 16.7 | 15.7 | 32.4 | 68.1 |

## h2-m6

| +s | Process | Lineage parent | Resolved parent (before root cut) | Link | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|---|---|
| 0 | firefox.exe | - | - | none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 1283 | payload.exe | firefox.exe (attack) | firefox.exe | guid | 0.0 | 20.2 | 15.6 | 35.8 | 35.8 |
| 1283 | conhost.exe | - | - | none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 1284 | payload.exe | payload.exe (attack) | payload.exe | guid | 0.0 | 16.7 | 15.7 | 32.4 | 68.1 |
