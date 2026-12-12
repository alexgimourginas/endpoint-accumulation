# Fragmentation adversary and launch conspicuousness

Score-level adversary: each attack's lineage split into k disconnected pieces, pieces 2..k started under an OS root (all their links to outside the piece removed); evidence and timing unchanged. Recorded (1x) timing, unmasked detections, mean over 5 seeds; thresholds from the calibration days. Units with fewer steps than k stay at one piece per step. Pre-registered in config/research.yaml.

## atlasv2 (16 units; lineage = path/os)

Steps per unit: h1-m1: 4, h1-m2: 3, h1-m3: 3, h1-m4: 4, h1-m5: 7, h1-m6: 4, h1-s1: 6, h1-s2: 3, h1-s3: 5, h1-s4: 4, h2-m1: 2, h2-m2: 2, h2-m3: 2, h2-m4: 1, h2-m5: 1, h2-m6: 2.

### Budget 1

| Detector | k=1 | k=2 | k=3 | k=4 | k=5 | k=6 | k=7 |
|---|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 |
| cusum | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| rba | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 |
| rba_centered | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 |
| nodlink | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| lineage_alt | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| lineage_x | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| hybrid | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| hybrid_x | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |

### Budget 2

| Detector | k=1 | k=2 | k=3 | k=4 | k=5 | k=6 | k=7 |
|---|---|---|---|---|---|---|---|
| none | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 |
| v1_600s | 1.2 | 1.2 | 1.2 | 1.2 | 1.2 | 1.2 | 1.2 |
| fixed_3600s | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 |
| cusum | 1.6 | 1.6 | 1.6 | 1.6 | 1.6 | 1.6 | 1.6 |
| rba | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 |
| rba_centered | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 |
| nodlink | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| lineage | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| lineage_alt | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| lineage_x | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| hybrid | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| hybrid_x | 4.0 | 4.0 | 2.0 | 1.0 | 1.0 | 1.0 | 1.0 |

### Budget 5

| Detector | k=1 | k=2 | k=3 | k=4 | k=5 | k=6 | k=7 |
|---|---|---|---|---|---|---|---|
| none | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 |
| v1_600s | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 |
| fixed_3600s | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 | 2.8 |
| cusum | 2.6 | 2.6 | 2.6 | 2.6 | 2.6 | 2.6 | 2.6 |
| rba | 6.0 | 6.0 | 6.0 | 6.0 | 6.0 | 6.0 | 6.0 |
| rba_centered | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 | 2.0 |
| nodlink | 4.4 | 4.4 | 4.4 | 4.4 | 4.4 | 4.4 | 4.4 |
| lineage | 10.0 | 10.0 | 9.2 | 9.2 | 9.2 | 9.2 | 9.2 |
| lineage_alt | 10.0 | 10.0 | 9.2 | 9.2 | 9.2 | 9.2 | 9.2 |
| lineage_x | 10.0 | 10.0 | 9.2 | 9.2 | 9.2 | 9.2 | 9.2 |
| hybrid | 7.6 | 6.4 | 5.4 | 5.0 | 5.0 | 5.0 | 5.0 |
| hybrid_x | 7.6 | 6.4 | 5.4 | 5.0 | 5.0 | 5.0 | 5.0 |

### Launches by the Task Scheduler host, services.exe and wmiprvse.exe

Share of such processes with points > 0 from each source (autoencoder: mean over seeds).

| Parent | Side | Processes | Sigma | Novelty | Autoencoder | Any |
|---|---|---|---|---|---|---|
| task scheduler | benign | 206 | 0.000 | 0.000 | 0.000 | 0.000 |
| task scheduler | attack | 0 | - | - | - | - |
| services.exe | benign | 601 | 0.000 | 0.205 | 0.291 | 0.418 |
| services.exe | attack | 2 | 0.000 | 0.000 | 0.500 | 0.500 |
| wmiprvse.exe | benign | 0 | - | - | - | - |
| wmiprvse.exe | attack | 0 | - | - | - | - |

## optc (15 units; lineage = path/rule)

Steps per unit: sc1@sysclient0104: 1, sc1@sysclient0170: 1, sc1@sysclient0201: 3, sc1@sysclient0205: 1, sc1@sysclient0255: 1, sc1@sysclient0321: 1, sc1@sysclient0355: 1, sc1@sysclient0402: 2, sc1@sysclient0419: 1, sc1@sysclient0462: 1, sc2@sysclient0069: 1, sc2@sysclient0203: 1, sc2@sysclient0358: 1, sc3@sysclient0051: 2, sc3@sysclient0351: 1.

### Budget 1

| Detector | k=1 | k=2 | k=3 |
|---|---|---|---|
| none | 7.0 | 7.0 | 7.0 |
| v1_600s | 7.0 | 7.0 | 7.0 |
| fixed_3600s | 2.4 | 2.4 | 2.4 |
| cusum | 0.6 | 0.6 | 0.6 |
| rba | 0.0 | 0.0 | 0.0 |
| rba_centered | 0.0 | 0.0 | 0.0 |
| nodlink | 1.4 | 1.4 | 1.4 |
| lineage | 1.0 | 1.0 | 0.0 |
| lineage_alt | 0.2 | 0.2 | 0.0 |
| lineage_x | 2.0 | 2.0 | 1.0 |
| hybrid | 7.0 | 7.0 | 7.0 |
| hybrid_x | 7.0 | 7.0 | 7.0 |

### Budget 2

| Detector | k=1 | k=2 | k=3 |
|---|---|---|---|
| none | 7.0 | 7.0 | 7.0 |
| v1_600s | 7.0 | 7.0 | 7.0 |
| fixed_3600s | 2.4 | 2.4 | 2.4 |
| cusum | 2.4 | 2.4 | 2.4 |
| rba | 0.0 | 0.0 | 0.0 |
| rba_centered | 0.0 | 0.0 | 0.0 |
| nodlink | 2.4 | 2.4 | 2.4 |
| lineage | 1.0 | 1.0 | 0.0 |
| lineage_alt | 0.2 | 0.2 | 0.0 |
| lineage_x | 2.0 | 2.0 | 1.0 |
| hybrid | 7.0 | 7.0 | 7.0 |
| hybrid_x | 7.0 | 7.0 | 7.0 |

### Budget 5

| Detector | k=1 | k=2 | k=3 |
|---|---|---|---|
| none | 8.0 | 8.0 | 8.0 |
| v1_600s | 8.0 | 8.0 | 8.0 |
| fixed_3600s | 2.8 | 2.8 | 2.8 |
| cusum | 3.8 | 3.8 | 3.8 |
| rba | 0.0 | 0.0 | 0.0 |
| rba_centered | 1.0 | 1.0 | 1.0 |
| nodlink | 2.6 | 2.6 | 2.6 |
| lineage | 1.2 | 1.2 | 0.4 |
| lineage_alt | 4.0 | 3.0 | 3.0 |
| lineage_x | 2.2 | 2.2 | 1.4 |
| hybrid | 7.0 | 7.0 | 7.0 |
| hybrid_x | 7.0 | 7.0 | 7.0 |

### Launches by the Task Scheduler host, services.exe and wmiprvse.exe

Share of such processes with points > 0 from each source (autoencoder: mean over seeds).

| Parent | Side | Processes | Sigma | Novelty | Autoencoder | Any |
|---|---|---|---|---|---|---|
| task scheduler | benign | 0 | - | - | - | - |
| task scheduler | attack | 0 | - | - | - | - |
| services.exe | benign | 34130 | 0.000 | 0.000 | 0.008 | 0.008 |
| services.exe | attack | 0 | - | - | - | - |
| wmiprvse.exe | benign | 5 | 0.600 | 1.000 | 1.000 | 1.000 |
| wmiprvse.exe | attack | 7 | 0.857 | 1.000 | 1.000 | 1.000 |
