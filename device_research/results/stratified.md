# Detections by attack-unit step count (post hoc, descriptive)

Not pre-registered; added before the paper to explain the cross-dataset difference. Nothing here is tuned or selected. A unit is single-step when all its labeled processes fall within one step (step_merge_s, as in the sensitivity runs). Unmasked detections, mean over 5 seeds. Worst gap: the fixed inter-step gap with the lowest total for that detector and budget (as in hybrid_summary.md), single host; single-step units have no inter-step gap to stretch, so their worst-gap count only moves through the placement into another benign stream.

First source: the source(s) with points on the earliest labeled process of the unit (up to the alerting process) that had any; counted over 1x detections, mean over seeds. Own points: detections whose alerting process had points of its own (the rest alerted only on a score inherited along the lineage).

## atlasv2 (lineage = path/os; 2 single-step, 14 multi-step units)

Steps per unit: h1-m1: 4, h1-m2: 3, h1-m3: 3, h1-m4: 4, h1-m5: 7, h1-m6: 4, h1-s1: 6, h1-s2: 3, h1-s3: 5, h1-s4: 4, h2-m1: 2, h2-m2: 2, h2-m3: 2, h2-m4: 1, h2-m5: 1, h2-m6: 2.

### Budget 1

| Detector | 1x single /2 | 1x multi /14 | worst gap single | worst gap multi | first source (single) | first source (multi) | own points single / multi |
|---|---|---|---|---|---|---|---|
| event-only | 0.0 | 0.0 | 0.0 (60) | 0.0 (60) | - | - | 0.0 / 0.0 |
| v1 chain | 0.0 | 0.0 | 0.0 (60) | 0.0 (60) | - | - | 0.0 / 0.0 |
| fixed 1 h | 0.0 | 0.4 | 0.0 (60) | 0.0 (60) | - | autoencoder 0.2, novelty 0.2 | 0.0 / 0.4 |
| CUSUM | 0.0 | 1.0 | 0.0 (60) | 0.0 (60) | - | autoencoder 0.2, novelty 0.8 | 0.0 / 1.0 |
| RBA (Uetz et al.), trailing | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| RBA (Uetz et al.), centred +30 min | 0.0 | 2.8 | 0.0 (60) | 4.0 (60) | - | autoencoder 0.6, novelty 2.2 | 0.0 / 2.8 |
| NODLINK-style decay | 0.0 | 0.0 | 0.0 (60) | 0.0 (60) | - | - | 0.0 / 0.0 |
| lineage (selected) | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| lineage, other roots | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| lineage + cross-host | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| hybrid | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| hybrid + cross-host | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |

Hybrid side that crossed first (1x): hybrid single: -; hybrid multi: lineage 4.0; hybrid_x single: -; hybrid_x multi: lineage 4.0.

### Budget 2

| Detector | 1x single /2 | 1x multi /14 | worst gap single | worst gap multi | first source (single) | first source (multi) | own points single / multi |
|---|---|---|---|---|---|---|---|
| event-only | 0.0 | 0.4 | 0.0 (60) | 0.4 (60) | - | autoencoder 0.2, novelty 0.2 | 0.0 / 0.4 |
| v1 chain | 0.0 | 1.2 | 0.0 (60) | 1.2 (60) | - | autoencoder 0.6, novelty 0.6 | 0.0 / 1.2 |
| fixed 1 h | 0.0 | 2.0 | 0.0 (60) | 0.0 (60) | - | novelty 1.8, novelty+autoencoder 0.2 | 0.0 / 2.0 |
| CUSUM | 0.0 | 1.6 | 0.0 (60) | 0.0 (60) | - | novelty 1.4, novelty+autoencoder 0.2 | 0.0 / 1.6 |
| RBA (Uetz et al.), trailing | 0.0 | 5.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 3.2, novelty+autoencoder 0.2 | 0.0 / 5.0 |
| RBA (Uetz et al.), centred +30 min | 0.0 | 2.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 0.6, novelty 1.4 | 0.0 / 2.0 |
| NODLINK-style decay | 0.0 | 1.0 | 0.0 (60) | 0.0 (60) | - | novelty 1.0 | 0.0 / 0.0 |
| lineage (selected) | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| lineage, other roots | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| lineage + cross-host | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| hybrid | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| hybrid + cross-host | 0.0 | 4.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |

Hybrid side that crossed first (1x): hybrid single: -; hybrid multi: lineage 4.0; hybrid_x single: -; hybrid_x multi: lineage 4.0.

### Budget 5

| Detector | 1x single /2 | 1x multi /14 | worst gap single | worst gap multi | first source (single) | first source (multi) | own points single / multi |
|---|---|---|---|---|---|---|---|
| event-only | 0.0 | 5.0 | 0.0 (60) | 5.0 (60) | - | autoencoder 1.6, novelty 3.4 | 0.0 / 5.0 |
| v1 chain | 0.0 | 4.0 | 0.0 (600) | 4.0 (600) | - | autoencoder 1.6, novelty 2.4 | 0.0 / 4.0 |
| fixed 1 h | 0.0 | 2.8 | 0.0 (60) | 0.0 (60) | - | autoencoder 1.2, novelty 1.6 | 0.0 / 2.6 |
| CUSUM | 0.0 | 2.6 | 0.0 (60) | 0.0 (60) | - | autoencoder 1.4, novelty 1.2 | 0.0 / 1.8 |
| RBA (Uetz et al.), trailing | 0.0 | 6.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 1.6, novelty 4.2, novelty+autoencoder 0.2 | 0.0 / 6.0 |
| RBA (Uetz et al.), centred +30 min | 0.0 | 2.0 | 0.0 (60) | 4.0 (60) | - | autoencoder 0.6, novelty 1.4 | 0.0 / 2.0 |
| NODLINK-style decay | 0.0 | 4.4 | 0.0 (600) | 1.8 (600) | - | autoencoder 1.4, novelty 3.0 | 0.0 / 4.4 |
| lineage (selected) | 0.0 | 10.0 | 0.0 (60) | 10.0 (60) | - | autoencoder 3.6, novelty 6.4 | 0.0 / 10.0 |
| lineage, other roots | 0.0 | 10.0 | 0.0 (60) | 10.0 (60) | - | autoencoder 3.6, novelty 6.4 | 0.0 / 10.0 |
| lineage + cross-host | 0.0 | 10.0 | 0.0 (60) | 10.0 (60) | - | autoencoder 3.6, novelty 6.4 | 0.0 / 10.0 |
| hybrid | 0.0 | 7.6 | 0.0 (60) | 7.6 (60) | - | autoencoder 2.4, novelty 5.2 | 0.0 / 7.6 |
| hybrid + cross-host | 0.0 | 7.6 | 0.0 (60) | 7.6 (60) | - | autoencoder 2.4, novelty 5.2 | 0.0 / 7.6 |

Hybrid side that crossed first (1x): hybrid single: -; hybrid multi: event-only 0.4, lineage 7.2; hybrid_x single: -; hybrid_x multi: event-only 0.4, lineage 7.2.

### Per unit (budget 2, 1x)

| Unit | Steps | Labeled processes | With points | Steps with points | event-only | lineage | hybrid | RBA trailing | First source (event-only) |
|---|---|---|---|---|---|---|---|---|---|
| h1-m1 | 4 | 15 | 5.0 | 3.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h1-m2 | 3 | 7 | 4.0 | 2.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h1-m3 | 3 | 7 | 4.0 | 2.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h1-m4 | 4 | 7 | 4.0 | 2.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h1-m5 | 7 | 33 | 11.2 | 5.0 | 0.0 | 1.0 | 1.0 | 1.0 | - |
| h1-m6 | 4 | 11 | 6.0 | 2.0 | 0.2 | 1.0 | 1.0 | 1.0 | novelty |
| h1-s1 | 6 | 13 | 5.6 | 4.6 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h1-s2 | 3 | 7 | 4.0 | 2.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h1-s3 | 5 | 16 | 8.6 | 3.6 | 0.2 | 1.0 | 1.0 | 1.0 | autoencoder |
| h1-s4 | 4 | 20 | 8.0 | 3.0 | 0.0 | 1.0 | 1.0 | 1.0 | - |
| h2-m1 | 2 | 5 | 3.2 | 2.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h2-m2 | 2 | 5 | 4.0 | 2.0 | 0.0 | 0.0 | 0.0 | 1.0 | - |
| h2-m3 | 2 | 4 | 2.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h2-m4 | 1 | 3 | 2.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h2-m5 | 1 | 3 | 2.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| h2-m6 | 2 | 4 | 2.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |

## optc (lineage = path/rule; 12 single-step, 3 multi-step units)

Steps per unit: sc1@sysclient0104: 1, sc1@sysclient0170: 1, sc1@sysclient0201: 3, sc1@sysclient0205: 1, sc1@sysclient0255: 1, sc1@sysclient0321: 1, sc1@sysclient0355: 1, sc1@sysclient0402: 2, sc1@sysclient0419: 1, sc1@sysclient0462: 1, sc2@sysclient0069: 1, sc2@sysclient0203: 1, sc2@sysclient0358: 1, sc3@sysclient0051: 2, sc3@sysclient0351: 1.

### Budget 1

| Detector | 1x single /12 | 1x multi /3 | worst gap single | worst gap multi | first source (single) | first source (multi) | own points single / multi |
|---|---|---|---|---|---|---|---|
| event-only | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |
| v1 chain | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |
| fixed 1 h | 0.0 | 2.4 | 0.0 (3600) | 1.8 (3600) | - | novelty 0.6, novelty+autoencoder 1.0, sigma+novelty+autoencoder 0.8 | 0.0 / 2.4 |
| CUSUM | 0.0 | 0.6 | 0.0 (60) | 0.6 (60) | - | novelty 0.2, novelty+autoencoder 0.2, sigma+novelty+autoencoder 0.2 | 0.0 / 0.6 |
| RBA (Uetz et al.), trailing | 0.0 | 0.0 | 0.0 (60) | 0.0 (60) | - | - | 0.0 / 0.0 |
| RBA (Uetz et al.), centred +30 min | 0.0 | 0.0 | 0.0 (60) | 0.0 (60) | - | - | 0.0 / 0.0 |
| NODLINK-style decay | 0.0 | 1.4 | 0.0 (60) | 1.4 (60) | - | novelty 0.6, sigma+novelty+autoencoder 0.8 | 0.0 / 1.4 |
| lineage (selected) | 0.0 | 1.0 | 0.0 (60) | 1.0 (60) | - | novelty 1.0 | 0.0 / 1.0 |
| lineage, other roots | 0.0 | 0.2 | 0.0 (60) | 0.2 (60) | - | novelty 0.2 | 0.0 / 0.2 |
| lineage + cross-host | 0.0 | 2.0 | 0.0 (60) | 2.0 (60) | - | novelty 1.0, sigma+novelty+autoencoder 1.0 | 0.0 / 2.0 |
| hybrid | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |
| hybrid + cross-host | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |

Hybrid side that crossed first (1x): hybrid single: event-only 5.0; hybrid multi: event-only 2.0; hybrid_x single: event-only 5.0; hybrid_x multi: event-only 2.0.

### Budget 2

| Detector | 1x single /12 | 1x multi /3 | worst gap single | worst gap multi | first source (single) | first source (multi) | own points single / multi |
|---|---|---|---|---|---|---|---|
| event-only | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |
| v1 chain | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |
| fixed 1 h | 0.0 | 2.4 | 0.0 (60) | 2.4 (60) | - | novelty 0.6, novelty+autoencoder 1.0, sigma+novelty+autoencoder 0.8 | 0.0 / 2.4 |
| CUSUM | 0.0 | 2.4 | 0.0 (60) | 2.4 (60) | - | novelty 0.6, novelty+autoencoder 1.0, sigma+novelty+autoencoder 0.8 | 0.0 / 2.4 |
| RBA (Uetz et al.), trailing | 0.0 | 0.0 | 0.0 (60) | 0.0 (60) | - | - | 0.0 / 0.0 |
| RBA (Uetz et al.), centred +30 min | 0.0 | 0.0 | 0.0 (60) | 0.0 (60) | - | - | 0.0 / 0.0 |
| NODLINK-style decay | 0.0 | 2.4 | 0.0 (60) | 1.8 (60) | - | novelty 0.6, novelty+autoencoder 1.0, sigma+novelty+autoencoder 0.8 | 0.0 / 2.4 |
| lineage (selected) | 0.0 | 1.0 | 0.0 (60) | 1.0 (60) | - | novelty 1.0 | 0.0 / 1.0 |
| lineage, other roots | 0.0 | 0.2 | 0.0 (60) | 0.2 (60) | - | novelty 0.2 | 0.0 / 0.2 |
| lineage + cross-host | 0.0 | 2.0 | 0.0 (60) | 2.0 (60) | - | novelty 1.0, sigma+novelty+autoencoder 1.0 | 0.0 / 2.0 |
| hybrid | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |
| hybrid + cross-host | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |

Hybrid side that crossed first (1x): hybrid single: event-only 5.0; hybrid multi: event-only 2.0; hybrid_x single: event-only 5.0; hybrid_x multi: event-only 2.0.

### Budget 5

| Detector | 1x single /12 | 1x multi /3 | worst gap single | worst gap multi | first source (single) | first source (multi) | own points single / multi |
|---|---|---|---|---|---|---|---|
| event-only | 5.0 | 3.0 | 5.0 (60) | 3.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, novelty+autoencoder 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 3.0 |
| v1 chain | 5.0 | 3.0 | 5.0 (60) | 3.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, novelty+autoencoder 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 3.0 |
| fixed 1 h | 0.0 | 2.8 | 0.0 (60) | 2.4 (60) | - | novelty 1.0, novelty+autoencoder 1.0, sigma+novelty+autoencoder 0.8 | 0.0 / 2.8 |
| CUSUM | 1.0 | 2.8 | 0.0 (3600) | 2.6 (3600) | novelty+autoencoder 1.0 | novelty 1.0, novelty+autoencoder 1.0, sigma+novelty+autoencoder 0.8 | 1.0 / 2.8 |
| RBA (Uetz et al.), trailing | 0.0 | 0.0 | 0.0 (60) | 0.0 (60) | - | - | 0.0 / 0.0 |
| RBA (Uetz et al.), centred +30 min | 0.0 | 1.0 | 0.0 (3600) | 0.0 (3600) | - | novelty 1.0 | 0.0 / 1.0 |
| NODLINK-style decay | 0.0 | 2.6 | 0.0 (60) | 2.6 (60) | - | novelty 0.8, novelty+autoencoder 1.0, sigma+novelty+autoencoder 0.8 | 0.0 / 2.6 |
| lineage (selected) | 0.2 | 1.0 | 0.2 (60) | 1.0 (60) | novelty+autoencoder 0.2 | novelty 1.0 | 0.2 / 1.0 |
| lineage, other roots | 1.0 | 3.0 | 1.0 (60) | 3.0 (60) | novelty+autoencoder 1.0 | novelty 1.0, novelty+autoencoder 1.0, sigma+novelty+autoencoder 1.0 | 1.0 / 2.2 |
| lineage + cross-host | 0.2 | 2.0 | 0.2 (60) | 2.0 (60) | novelty+autoencoder 0.2 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 0.2 / 2.0 |
| hybrid | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |
| hybrid + cross-host | 5.0 | 2.0 | 5.0 (60) | 2.0 (60) | sigma+novelty+autoencoder 5.0 | novelty 1.0, sigma+novelty+autoencoder 1.0 | 5.0 / 2.0 |

Hybrid side that crossed first (1x): hybrid single: event-only 5.0; hybrid multi: event-only 2.0; hybrid_x single: event-only 5.0; hybrid_x multi: event-only 2.0.

### Per unit (budget 2, 1x)

| Unit | Steps | Labeled processes | With points | Steps with points | event-only | lineage | hybrid | RBA trailing | First source (event-only) |
|---|---|---|---|---|---|---|---|---|---|
| sc1@sysclient0104 | 1 | 2 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 | 0.0 | sigma+novelty+autoencoder |
| sc1@sysclient0170 | 1 | 2 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 | 0.0 | sigma+novelty+autoencoder |
| sc1@sysclient0201 | 3 | 216 | 132.2 | 3.0 | 1.0 | 1.0 | 1.0 | 0.0 | novelty |
| sc1@sysclient0205 | 1 | 2 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 | 0.0 | sigma+novelty+autoencoder |
| sc1@sysclient0255 | 1 | 2 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 | 0.0 | sigma+novelty+autoencoder |
| sc1@sysclient0321 | 1 | 1 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 | 0.0 | sigma+novelty+autoencoder |
| sc1@sysclient0355 | 1 | 1 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| sc1@sysclient0402 | 2 | 213 | 171.0 | 2.0 | 1.0 | 0.0 | 1.0 | 0.0 | sigma+novelty+autoencoder |
| sc1@sysclient0419 | 1 | 1 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| sc1@sysclient0462 | 1 | 1 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| sc2@sysclient0069 | 1 | 1 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| sc2@sysclient0203 | 1 | 2 | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| sc2@sysclient0358 | 1 | 1 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| sc3@sysclient0051 | 2 | 54 | 46.2 | 2.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
| sc3@sysclient0351 | 1 | 8 | 8.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | - |
