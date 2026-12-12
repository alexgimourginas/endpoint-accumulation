# Lineage variant selection on calibration days

Rule (config/device.yaml lineage.selection, fixed before testing): budget 2/host-week; feasible if leave-one-day-out held-out false alerts exceed the budget by at most 1.0 episodes over all folds; then lowest mean probe-chain length; ties to the simpler variant (path < top_m < sources, smaller m) and roots (os < rule). Probe chains: [['unknown_binary'], ['odd_behaviour'], ['unknown_binary', 'suspicious_command', 'odd_behaviour']] with points {'unknown_binary': {'sigma': 0.0, 'novelty': 0.6, 'autoencoder': 0.6}, 'suspicious_command': {'sigma': 0.4, 'novelty': 0.0, 'autoencoder': 0.0}, 'odd_behaviour': {'sigma': 0.0, 'novelty': 0.0, 'autoencoder': 0.6}} (fractions of each source's cap). Means over 5 seeds. No attack data is used.

## atlasv2

Selected: **path/os**.

| Candidate | Transfer excess (episodes) | Feasible | Probe length | Thr B1 | Thr B2 | Thr B5 |
|---|---|---|---|---|---|---|
| path/rule | -0.40 | yes | 8.80 | 203.3 | 203.3 | 101.6 |
| path/os | -0.40 | yes | 8.80 | 203.3 | 203.3 | 101.6 |
| top_m2/rule | -0.40 | yes | 21.00 | 168.2 | 112.6 | 79.0 |
| top_m3/rule | -0.40 | yes | 21.00 | 203.3 | 155.8 | 86.9 |
| top_m5/rule | -0.40 | yes | 21.00 | 203.3 | 203.3 | 101.6 |
| sources/rule | -0.40 | yes | 21.00 | 89.1 | 88.1 | 79.1 |
| top_m2/os | -0.40 | yes | 21.00 | 168.2 | 112.6 | 83.5 |
| top_m3/os | -0.40 | yes | 21.00 | 203.3 | 155.8 | 86.6 |
| top_m5/os | -0.40 | yes | 21.00 | 203.3 | 203.3 | 101.6 |
| sources/os | -0.40 | yes | 21.00 | 89.1 | 88.1 | 79.1 |

## optc

Selected: **path/rule** (no candidate met the transfer rule; chosen from all).

| Candidate | Transfer excess (episodes) | Feasible | Probe length | Thr B1 | Thr B2 | Thr B5 |
|---|---|---|---|---|---|---|
| path/rule | 5.49 | no | 9.33 | 215.0 | 214.7 | 185.1 |
| path/os | 4.29 | no | 10.20 | 234.4 | 234.3 | 110.4 |
| top_m2/rule | 5.29 | no | 21.00 | 140.4 | 140.2 | 123.9 |
| top_m3/rule | 8.09 | no | 21.00 | 192.9 | 192.9 | 167.4 |
| top_m5/rule | 5.49 | no | 21.00 | 215.0 | 214.7 | 185.1 |
| sources/rule | 4.89 | no | 21.00 | 87.1 | 86.2 | 65.9 |
| top_m2/os | 4.49 | no | 21.00 | 140.4 | 140.2 | 93.7 |
| top_m3/os | 5.89 | no | 21.00 | 189.8 | 179.4 | 110.0 |
| top_m5/os | 4.29 | no | 21.00 | 234.4 | 234.3 | 110.4 |
| sources/os | 4.09 | no | 21.00 | 87.1 | 86.2 | 66.3 |

