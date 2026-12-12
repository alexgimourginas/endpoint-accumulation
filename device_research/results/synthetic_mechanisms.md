# SYNTHETIC mechanism checks (not dataset results)

Controlled process trees, seed 7, run through the real scoring code. Every check asserts its property; all passed. Figures in device_research/results/figures/synthetic_*.png.

## (a) Delay invariance

Score at the attack chain's last process (5 processes) per inter-step gap.

| Accumulator | 1 min | 10 min | 60 min | 360 min | 1440 min |
|---|---|---|---|---|---|
| lineage path | 155.0 | 155.0 | 155.0 | 155.0 | 155.0 |
| lineage sources | 55.0 | 55.0 | 55.0 | 55.0 | 55.0 |
| fixed 1 h | 155.0 | 163.0 | 44.8 | 87.8 | 123.2 |
| decay 1 h | 151.4 | 128.8 | 106.0 | 125.5 | 128.9 |
| cusum | 115.0 | 30.0 | 30.0 | 30.0 | 30.0 |

## (b) Benign activity outside the chain

Score at the chain's last process per benign rate (benign evidence tripled).

| Accumulator | 0.0/min | 0.5/min | 2.0/min | 8.0/min |
|---|---|---|---|---|
| lineage path | 155.0 | 155.0 | 155.0 | 155.0 |
| lineage sources | 55.0 | 55.0 | 55.0 | 55.0 |
| fixed 1 h | 155.0 | 221.8 | 583.5 | 1129.0 |

## (c) Roots

explorer.exe scores 60 once and starts the given number of benign children; half of them start one grandchild each, so the tree holds 1.5 times as many descendants. Cells: benign descendants at or above 60 (path variant).

| Direct children of explorer.exe | 10 | 100 | 1000 | 5000 |
|---|---|---|---|---|
| no roots | 15 | 150 | 1500 | 7500 |
| OS roots | 0 | 0 | 0 | 0 |

## (d) Masking

| Accumulator | Detected at (h) | Episode opened at (h) | Masked |
|---|---|---|---|
| fixed 1 h | 2.33 | 2.02 | True |
| lineage path | 2.33 | 2.33 | False |
