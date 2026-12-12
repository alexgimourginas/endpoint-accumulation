# Failure analysis: what the detectors miss and by how much

1x, means over 5 seeds, thresholds and scores exactly as in hybrid_eval. ATLASv2: the h2 units the selected lineage misses. OpTC (15 units): the 8 units the hybrid misses (the same 8 at every budget). `missing` = threshold minus the unit's peak score (positive = missed): lineage against the lineage budget threshold, event-only (the fused points of one process) against the event-only threshold. Hybrid ratios: the unit's peak score over that side's hybrid threshold; the hybrid alerts at 1. With points: labeled processes with points > 0 from any source. Parent: the lineage parent after the roots; `cut` = a resolved parent removed because it (or the process) is a root. The last unit per dataset is a detected one, for contrast.

## atlasv2: path/os

Lineage thresholds: B1 203.3, B2 203.3, B5 101.6. Event-only thresholds: B1 89.1, B2 88.1, B5 66.6. Hybrid thresholds (event-only / lineage): B1 89.1 / 203.3, B2 89.1 / 203.3, B5 88.1 / 131.3.

| Unit | Processes | With points | Linked to attack parent | Cut by root | Peak lineage | Peak event-only | Missing lineage B1 | Missing lineage B2 | Missing lineage B5 | Missing event-only B1 | Missing event-only B2 | Missing event-only B5 | Hybrid ratios B2 (event / lineage) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| h2-m1 | 5 | 3.2 | 2 | 3 | 84.8 | 35.8 | 118.5 | 118.5 | 16.8 | 53.3 | 52.3 | 30.8 | 0.40 / 0.42 |
| h2-m2 | 5 | 4.0 | 2 | 3 | 84.8 | 35.8 | 118.5 | 118.5 | 16.8 | 53.3 | 52.3 | 30.8 | 0.40 / 0.42 |
| h2-m3 | 4 | 2.0 | 2 | 0 | 68.1 | 35.8 | 135.1 | 135.1 | 33.4 | 53.3 | 52.3 | 30.8 | 0.40 / 0.34 |
| h2-m4 | 3 | 2.0 | 1 | 0 | 68.1 | 35.8 | 135.1 | 135.1 | 33.4 | 53.3 | 52.3 | 30.8 | 0.40 / 0.34 |
| h2-m5 | 3 | 2.0 | 1 | 0 | 68.1 | 35.8 | 135.1 | 135.1 | 33.4 | 53.3 | 52.3 | 30.8 | 0.40 / 0.34 |
| h2-m6 | 4 | 2.0 | 2 | 0 | 68.1 | 35.8 | 135.1 | 135.1 | 33.4 | 53.3 | 52.3 | 30.8 | 0.40 / 0.34 |
| h1-m1 | 15 | 5.0 | 6 | 0 | 134.1 | 48.2 | 69.2 | 69.2 | -32.5 | 40.9 | 39.9 | 18.4 | 0.54 / 0.66 |

### h2-m1

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| payload.exe | payload.exe (attack) | payload.exe | 0.0 | 16.7 | 15.7 | 32.4 | 84.8 |
| payload.exe | firefox.exe (attack) | firefox.exe | 0.0 | 20.2 | 15.6 | 35.8 | 52.4 |
| firefox.exe | - | explorer.exe (cut) | 0.0 | 16.7 | 0.0 | 16.7 | 16.7 |
| explorer.exe | - | userinit.exe (cut) | 0.0 | 0.0 | 3.1 | 3.1 | 3.1 |
| conhost.exe | - | csrss.exe (cut) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

### h2-m2

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| payload.exe | payload.exe (attack) | payload.exe | 0.0 | 16.7 | 15.7 | 32.4 | 84.8 |
| payload.exe | firefox.exe (attack) | firefox.exe | 0.0 | 20.2 | 15.6 | 35.8 | 52.4 |
| explorer.exe | - | userinit.exe (cut) | 0.0 | 19.1 | 3.1 | 22.2 | 22.2 |
| firefox.exe | - | explorer.exe (cut) | 0.0 | 16.7 | 0.0 | 16.7 | 16.7 |
| conhost.exe | - | csrss.exe (cut) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

### h2-m3

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| payload.exe | payload.exe (attack) | payload.exe | 0.0 | 16.7 | 15.7 | 32.4 | 68.1 |
| payload.exe | firefox.exe (attack) | firefox.exe | 0.0 | 20.2 | 15.6 | 35.8 | 35.8 |
| firefox.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| conhost.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

### h2-m4

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| payload.exe | payload.exe (attack) | payload.exe | 0.0 | 16.7 | 15.7 | 32.4 | 68.1 |
| payload.exe | - | - | 0.0 | 20.2 | 15.6 | 35.8 | 35.8 |
| conhost.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

### h2-m5

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| payload.exe | payload.exe (attack) | payload.exe | 0.0 | 16.7 | 15.7 | 32.4 | 68.1 |
| payload.exe | - | - | 0.0 | 20.2 | 15.6 | 35.8 | 35.8 |
| conhost.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

### h2-m6

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| payload.exe | payload.exe (attack) | payload.exe | 0.0 | 16.7 | 15.7 | 32.4 | 68.1 |
| payload.exe | firefox.exe (attack) | firefox.exe | 0.0 | 20.2 | 15.6 | 35.8 | 35.8 |
| firefox.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| conhost.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

### h1-m1

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| payload.exe | payload.exe (attack) | payload.exe | 0.0 | 16.7 | 30.0 | 46.6 | 134.1 |
| payload.exe | cmd.exe (attack) | cmd.exe | 0.0 | 20.2 | 28.0 | 48.2 | 87.5 |
| cmd.exe | plugin-container.exe (attack) | plugin-container.exe | 0.0 | 19.1 | 0.0 | 19.1 | 39.3 |
| plugin-container.exe | firefox.exe (attack) | firefox.exe | 0.0 | 20.2 | 0.0 | 20.2 | 20.2 |
| python.exe | cmd.exe (attack) | cmd.exe | 0.0 | 0.0 | 17.2 | 17.2 | 17.2 |
| cmd.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| conhost.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| conhost.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| firefox.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| firefox.exe | firefox.exe (attack) | firefox.exe | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| cmd.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| conhost.exe | - | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| (3 more with lower lineage scores) | | | | | | | |

## optc: path/rule

Lineage thresholds: B1 215.0, B2 214.7, B5 185.1. Event-only thresholds: B1 81.6, B2 81.5, B5 65.3. Hybrid thresholds (event-only / lineage): B1 81.9 / 219.2, B2 81.6 / 214.7, B5 81.5 / 211.4.

| Unit | Processes | With points | Linked to attack parent | Cut by root | Peak lineage | Peak event-only | Missing lineage B1 | Missing lineage B2 | Missing lineage B5 | Missing event-only B1 | Missing event-only B2 | Missing event-only B5 | Hybrid ratios B2 (event / lineage) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| sc1@sysclient0355 | 1 | 0.0 | 0 | 0 | 99.4 | 0.0 | 115.6 | 115.2 | 85.7 | 81.6 | 81.5 | 65.3 | 0.00 / 0.46 |
| sc1@sysclient0419 | 1 | 0.0 | 0 | 0 | 99.4 | 0.0 | 115.6 | 115.2 | 85.7 | 81.6 | 81.5 | 65.3 | 0.00 / 0.46 |
| sc1@sysclient0462 | 1 | 0.0 | 0 | 0 | 99.4 | 0.0 | 115.6 | 115.2 | 85.7 | 81.6 | 81.5 | 65.3 | 0.00 / 0.46 |
| sc2@sysclient0069 | 1 | 0.0 | 0 | 0 | 48.7 | 0.0 | 166.3 | 165.9 | 136.4 | 81.6 | 81.5 | 65.3 | 0.00 / 0.23 |
| sc2@sysclient0203 | 2 | 1.0 | 1 | 0 | 48.3 | 48.3 | 166.7 | 166.3 | 136.7 | 33.2 | 33.2 | 17.0 | 0.59 / 0.23 |
| sc2@sysclient0358 | 1 | 0.0 | 0 | 0 | 48.3 | 0.0 | 166.7 | 166.3 | 136.7 | 81.6 | 81.5 | 65.3 | 0.00 / 0.23 |
| sc3@sysclient0051 | 54 | 46.2 | 36 | 13 | 137.3 | 71.4 | 77.7 | 77.3 | 47.8 | 10.2 | 10.1 | -6.1 | 0.88 / 0.64 |
| sc3@sysclient0351 | 8 | 8.0 | 5 | 3 | 135.9 | 49.3 | 79.1 | 78.8 | 49.2 | 32.3 | 32.2 | 16.0 | 0.60 / 0.64 |
| sc1@sysclient0402 | 213 | 171.0 | 212 | 0 | 134.7 | 99.7 | 80.3 | 80.0 | 50.4 | -18.1 | -18.2 | -34.4 | 1.22 / 0.63 |

### sc1@sysclient0355

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| conhost.exe | powershell.exe | powershell.exe | 0.0 | 0.0 | 0.0 | 0.0 | 99.4 |

### sc1@sysclient0419

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| conhost.exe | powershell.exe | powershell.exe | 0.0 | 0.0 | 0.0 | 0.0 | 99.4 |

### sc1@sysclient0462

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| conhost.exe | powershell.exe | powershell.exe | 0.0 | 0.0 | 0.0 | 0.0 | 99.4 |

### sc2@sysclient0069

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| conhost.exe | powershell.exe | powershell.exe | 0.0 | 0.0 | 0.0 | 0.0 | 48.7 |

### sc2@sysclient0203

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| powershell.exe | wmiprvse.exe | wmiprvse.exe | 0.0 | 21.5 | 26.9 | 48.3 | 48.3 |
| conhost.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 0.0 | 0.0 | 48.3 |

### sc2@sysclient0358

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| conhost.exe | powershell.exe | powershell.exe | 0.0 | 0.0 | 0.0 | 0.0 | 48.3 |

### sc3@sysclient0051

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| net1.exe | net.exe (attack) | net.exe | 50.0 | 0.0 | 15.9 | 65.9 | 137.3 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.7 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| biguwcmnsucig.exe | cscript.exe (attack) | cscript.exe | 0.0 | 0.0 | 27.4 | 27.4 | 107.6 |
| (42 more with lower lineage scores) | | | | | | | |

### sc3@sysclient0351

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| ckfgw.exe | gup.exe (attack) | gup.exe | 0.0 | 21.5 | 27.9 | 49.3 | 135.9 |
| gup.exe | notepad++.exe (attack) | notepad++.exe | 0.0 | 22.4 | 21.3 | 43.8 | 86.6 |
| ckfgw.exe | gup.exe (attack) | gup.exe | 0.0 | 0.0 | 27.9 | 27.9 | 68.3 |
| notepad++.exe | - | explorer.exe (cut) | 0.0 | 22.4 | 20.4 | 42.8 | 42.8 |
| gup.exe | notepad++.exe (attack) | notepad++.exe | 0.0 | 0.0 | 21.2 | 21.2 | 40.4 |
| gup.exe | notepad++.exe (attack) | notepad++.exe | 0.0 | 0.0 | 21.2 | 21.2 | 40.3 |
| notepad++.exe | - | explorer.exe (cut) | 0.0 | 0.0 | 19.1 | 19.1 | 19.1 |
| notepad++.exe | - | explorer.exe (cut) | 0.0 | 0.0 | 19.1 | 19.1 | 19.1 |

### sc1@sysclient0402

| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | Autoencoder | Fused | Lineage |
|---|---|---|---|---|---|---|---|
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 22.4 | 12.5 | 35.0 | 134.7 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 17.6 | 17.6 | 117.3 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 16.3 | 16.3 | 116.0 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 16.3 | 16.3 | 116.0 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 16.3 | 16.3 | 116.0 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 16.2 | 16.2 | 116.0 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 13.1 | 13.1 | 112.8 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 13.1 | 13.1 | 112.8 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 13.1 | 13.1 | 112.8 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 13.1 | 13.1 | 112.8 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 13.1 | 13.1 | 112.8 |
| ping.exe | powershell.exe (attack) | powershell.exe | 0.0 | 0.0 | 13.1 | 13.1 | 112.8 |
| (201 more with lower lineage scores) | | | | | | | |

