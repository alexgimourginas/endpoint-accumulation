# Lineage accumulation on ATLASv2: 1x and score-level sensitivity

Seeds [1, 2, 3, 4, 5]. Fusion additive. Thresholds by leave-one-day-out over 2022-07-15, 2022-07-16, 2022-07-17 (0.700 pooled held-out host-weeks; budgets 1/host-week allow 0, 2/host-week allow 1, 5/host-week allow 3 alerts). Detectors for test refit on all three days. Alert episodes are state based (cool-down 600 s). Test background: Jul 18-19 per host. 16 attacks.

Each cell: attacks detected of 16 (mean over seeds); in square brackets, how many of those are masked (`m`): the host was already in an alert episode opened by benign activity before the attack's first step, so the attack adds nothing an analyst would see as new; in round brackets, the median time to detect from the first malicious action (first Security connection to attacker infrastructure). Detection: an attack step's accumulated score reaches the threshold. Detections before the first malicious action (on REAPr-labeled processes such as the browser launch) count with TTD 0. Unmasked detections = detected minus masked.

Gaps: `1x in capture` runs the accumulator over the original attack capture (its own benign events included). Every other column re-places only the attack steps' evidence into the real benign test stream at the attack's original time of day; `original gaps` keeps the recorded spacing, the others set every inter-step gap to the given value. Steps are bursts of attack process creations less than 60 s apart.

Ablation zeroes one evidence source on the attack steps only, as an attacker who removes that signal (for example novelty by masquerading as a known image) would; benign streams and thresholds are unchanged. Split puts alternate steps on h1 and h2.

Lineage: `lineage` sums the process's evidence and its ancestors' accumulated risk; `lineage_tree` sums every process created so far in the same component. No time decay in either. Inheritance stops at `smss.exe`, `wininit.exe`, `services.exe`, `repmgr.exe`, `svchost.exe`, `explorer.exe` (chosen on train days, see lineage_roots.md). 0.572 of process creations have a resolved parent; 0.023 keep one after root cuts and per-stream cuts.

Placement keeps each attack's own parent-child links (to other attack steps on the same host). Links from attack steps to non-attack processes are dropped when steps are placed, and links to steps put on the other host are dropped in the split spread, so splitting breaks lineage. `1x in capture` uses the capture's full lineage.

## Headline: unmasked detections of 16, all sources

Detected minus masked, mean over seeds. Single host first, then split across h1 and h2.

Budget 1/host-week

| Accumulator | 1x | orig | 1m | 10m | 1h | 6h | split orig | split 1m | split 10m | split 1h | split 6h |
|---|---|---|---|---|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 0.8 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.4 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.4 | 0.4 | 0.4 | 0.6 | 0.6 |
| cusum | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.0 | 0.2 | 0.0 | 0.0 | 0.0 | 0.2 | 0.4 | 0.4 | 0.4 | 0.0 | 0.0 |
| lineage | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

Budget 2/host-week

| Accumulator | 1x | orig | 1m | 10m | 1h | 6h | split orig | split 1m | split 10m | split 1h | split 6h |
|---|---|---|---|---|---|---|---|---|---|---|---|
| none | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 |
| v1_600s | 1.2 | 1.2 | 1.2 | 1.6 | 1.2 | 1.2 | 1.2 | 1.2 | 1.6 | 1.2 | 1.2 |
| fixed_600s | 3.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 3.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.0 | 1.0 |
| fixed_86400s | 1.0 | 0.8 | 0.2 | 0.2 | 0.2 | 1.2 | 0.6 | 0.6 | 0.6 | 1.2 | 4.2 |
| cusum | 2.4 | 0.8 | 0.0 | 0.2 | 0.0 | 0.8 | 0.4 | 0.4 | 0.2 | 0.8 | 3.2 |
| multiscale | 1.0 | 0.2 | 0.0 | 0.0 | 0.0 | 0.2 | 0.4 | 0.4 | 0.4 | 0.0 | 0.0 |
| lineage | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 4.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

Budget 5/host-week

| Accumulator | 1x | orig | 1m | 10m | 1h | 6h | split orig | split 1m | split 10m | split 1h | split 6h |
|---|---|---|---|---|---|---|---|---|---|---|---|
| none | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 | 5.0 |
| v1_600s | 4.0 | 4.0 | 4.8 | 4.0 | 4.0 | 4.0 | 4.0 | 4.8 | 4.0 | 4.0 | 4.0 |
| fixed_600s | 5.0 | 0.8 | 1.8 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 4.8 | 0.0 | 0.0 | 0.2 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.0 | 1.0 |
| fixed_86400s | 2.0 | 1.4 | 0.4 | 0.4 | 0.4 | 1.2 | 0.0 | 0.0 | 0.0 | 1.0 | 4.0 |
| cusum | 4.6 | 1.0 | 0.0 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 | 0.0 | 1.0 | 4.0 |
| multiscale | 3.0 | 0.2 | 0.2 | 0.2 | 0.2 | 0.2 | 0.6 | 0.4 | 0.4 | 0.4 | 0.0 |
| lineage | 10.0 | 10.0 | 10.0 | 10.0 | 10.0 | 10.0 | 10.0 | 10.0 | 10.0 | 10.0 | 10.0 |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## False alerts per host-week on the benign test streams (mean over seeds)

| Accumulator | B1 h1 | B1 h2 | B2 h1 | B2 h2 | B5 h1 | B5 h2 |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.8 | 0.0 | 4.2 |
| v1_600s | 0.0 | 0.0 | 0.0 | 4.2 | 0.0 | 4.2 |
| fixed_600s | 0.0 | 0.0 | 0.0 | 4.2 | 0.0 | 4.2 |
| fixed_3600s | 0.0 | 0.0 | 0.0 | 4.2 | 0.0 | 4.2 |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 8.4 | 0.0 | 4.2 |
| cusum | 0.0 | 0.0 | 0.0 | 3.4 | 0.0 | 4.2 |
| multiscale | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 4.2 |
| lineage | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 4.2 |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 1/host-week, single host, all sources

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 0.8 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.4 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| cusum | 1.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.0 (0 min) | 0.2 (0 min) | 0.0 | 0.0 | 0.0 | 0.2 (1 min) |
| lineage | 4.0 (5 min) | 4.0 (5 min) | 4.0 (3 min) | 4.0 (13 min) | 4.0 (63 min) | 4.0 (363 min) |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 1/host-week, single host, without sigma

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 0.8 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.4 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| cusum | 1.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.0 (0 min) | 0.2 (0 min) | 0.0 | 0.0 | 0.0 | 0.2 (1 min) |
| lineage | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 1/host-week, single host, without novelty

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 0.8 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.4 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| cusum | 0.8 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 1/host-week, single host, without autoencoder

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 0.8 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 0.4 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| cusum | 0.8 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | 1.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage | 2.0 (4 min) | 2.0 (4 min) | 2.0 (3 min) | 2.0 (12 min) | 2.0 (62 min) | 2.0 (362 min) |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 1/host-week, split host, all sources

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | - | 0.4 (8 min) | 0.4 (3 min) | 0.4 (17 min) | 0.6 (60 min) | 0.6 (3 min) |
| cusum | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | - | 0.4 (8 min) | 0.4 (3 min) | 0.4 (17 min) | 0.0 | 0.0 |
| lineage | - | 1.0 (6 min) | 1.0 (4 min) | 1.0 (13 min) | 1.0 (63 min) | 1.0 (363 min) |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 1/host-week, split host, without sigma

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | - | 0.0 | 0.0 | 0.0 | 0.2 (60 min) | 0.2 (361 min) |
| cusum | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | - | 0.2 (2 min) | 0.2 (1 min) | 0.2 (2 min) | 0.0 | 0.0 |
| lineage | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 1/host-week, split host, without novelty

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| cusum | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | - | 0.2 (2 min) | 0.2 (1 min) | 0.2 (2 min) | 0.0 | 0.0 |
| lineage | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 1/host-week, split host, without autoencoder

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_86400s | - | 0.2 (14 min) | 0.2 (5 min) | 0.2 (32 min) | 0.2 (182 min) | 0.0 |
| cusum | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| multiscale | - | 0.4 (8 min) | 0.4 (3 min) | 0.4 (17 min) | 0.0 | 0.0 |
| lineage | - | 1.0 (6 min) | 1.0 (4 min) | 1.0 (13 min) | 1.0 (63 min) | 1.0 (363 min) |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 2/host-week, single host, all sources

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.4 (0 min) | 0.4 (0 min) | 0.4 (0 min) | 0.4 (0 min) | 0.4 (0 min) | 0.4 (0 min) |
| v1_600s | 1.2 (0 min) | 1.2 (0 min) | 1.2 (0 min) | 1.6 (0 min) | 1.2 (0 min) | 1.2 (0 min) |
| fixed_600s | 3.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 3.0 (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) |
| fixed_86400s | 1.0 (0 min) | 3.6 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 4.0 [2.8m] (0 min) |
| cusum | 2.4 (0 min) | 3.2 [2.4m] (1 min) | 2.6 [2.6m] (0 min) | 2.6 [2.4m] (0 min) | 2.4 [2.4m] (0 min) | 3.2 [2.4m] (1 min) |
| multiscale | 1.0 (0 min) | 0.2 (0 min) | 0.0 | 0.0 | 0.0 | 0.2 (1 min) |
| lineage | 4.0 (5 min) | 4.0 (5 min) | 4.0 (3 min) | 4.0 (13 min) | 4.0 (63 min) | 4.0 (363 min) |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 2/host-week, single host, without sigma

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 3.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 3.0 (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) |
| fixed_86400s | 1.0 (0 min) | 3.6 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 4.0 [2.8m] (0 min) |
| cusum | 2.2 (0 min) | 3.2 [2.4m] (1 min) | 2.6 [2.6m] (0 min) | 2.6 [2.4m] (0 min) | 2.4 [2.4m] (0 min) | 3.2 [2.4m] (1 min) |
| multiscale | 1.0 (0 min) | 0.2 (0 min) | 0.0 | 0.0 | 0.0 | 0.2 (1 min) |
| lineage | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 2/host-week, single host, without novelty

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 3.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 2.6 (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) |
| fixed_86400s | 1.0 (0 min) | 3.6 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.8 [2.8m] (0 min) |
| cusum | 2.2 (0 min) | 3.0 [2.2m] (0 min) | 2.4 [2.4m] (0 min) | 2.2 [2.2m] (0 min) | 2.2 [2.2m] (0 min) | 3.0 [2.2m] (0 min) |
| multiscale | 1.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 2/host-week, single host, without autoencoder

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 3.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 3.0 (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) |
| fixed_86400s | 1.0 (0 min) | 3.6 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.0 [2.8m] (0 min) | 3.8 [2.8m] (0 min) |
| cusum | 2.2 (0 min) | 3.2 [2.4m] (1 min) | 2.6 [2.6m] (0 min) | 2.4 [2.4m] (0 min) | 2.4 [2.4m] (0 min) | 3.2 [2.4m] (1 min) |
| multiscale | 1.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage | 2.0 (4 min) | 2.0 (4 min) | 2.0 (3 min) | 2.0 (12 min) | 2.0 (62 min) | 2.0 (362 min) |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 2/host-week, split host, all sources

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.4 (0 min) | 0.4 (0 min) | 0.4 (0 min) | 0.4 (0 min) | 0.4 (0 min) |
| v1_600s | - | 1.2 (0 min) | 1.2 (0 min) | 1.6 (0 min) | 1.2 (0 min) | 1.2 (0 min) |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 1.0 [1.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [1.0m] (30 min) | 2.0 [1.0m] (0 min) |
| fixed_86400s | - | 6.6 [6.0m] (0 min) | 6.6 [6.0m] (0 min) | 6.6 [6.0m] (0 min) | 7.2 [6.0m] (0 min) | 10.0 [5.8m] (0 min) |
| cusum | - | 6.0 [5.6m] (0 min) | 6.2 [5.8m] (0 min) | 5.8 [5.6m] (0 min) | 5.6 [4.8m] (0 min) | 5.6 [2.4m] (0 min) |
| multiscale | - | 0.4 (8 min) | 0.4 (3 min) | 0.4 (17 min) | 0.0 | 0.0 |
| lineage | - | 1.0 (6 min) | 1.0 (4 min) | 1.0 (13 min) | 1.0 (63 min) | 1.0 (363 min) |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 2/host-week, split host, without sigma

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 1.0 [1.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [1.0m] (30 min) | 2.0 [1.0m] (0 min) |
| fixed_86400s | - | 6.6 [6.0m] (0 min) | 6.6 [6.0m] (0 min) | 6.6 [6.0m] (0 min) | 7.2 [6.0m] (0 min) | 10.0 [5.8m] (0 min) |
| cusum | - | 5.8 [5.6m] (0 min) | 6.0 [5.8m] (0 min) | 5.8 [5.6m] (0 min) | 5.6 [4.8m] (0 min) | 5.6 [2.4m] (0 min) |
| multiscale | - | 0.2 (2 min) | 0.2 (1 min) | 0.2 (2 min) | 0.0 | 0.0 |
| lineage | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 2/host-week, split host, without novelty

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 1.0 [1.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [1.0m] (30 min) | 2.0 [1.0m] (0 min) |
| fixed_86400s | - | 6.6 [6.0m] (0 min) | 6.6 [6.0m] (0 min) | 6.6 [6.0m] (0 min) | 7.2 [6.0m] (0 min) | 10.0 [5.8m] (0 min) |
| cusum | - | 5.4 [5.4m] (0 min) | 5.6 [5.6m] (0 min) | 5.4 [5.4m] (0 min) | 5.4 [4.6m] (0 min) | 5.4 [2.2m] (0 min) |
| multiscale | - | 0.2 (2 min) | 0.2 (1 min) | 0.2 (2 min) | 0.0 | 0.0 |
| lineage | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 2/host-week, split host, without autoencoder

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 1.0 [1.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [1.0m] (30 min) | 2.0 [1.0m] (0 min) |
| fixed_86400s | - | 6.6 [6.0m] (0 min) | 6.6 [6.0m] (0 min) | 6.6 [6.0m] (0 min) | 7.2 [6.0m] (0 min) | 10.0 [5.8m] (0 min) |
| cusum | - | 5.8 [5.6m] (0 min) | 6.0 [5.8m] (0 min) | 5.6 [5.6m] (0 min) | 5.6 [4.8m] (0 min) | 5.6 [2.4m] (0 min) |
| multiscale | - | 0.4 (8 min) | 0.4 (3 min) | 0.4 (17 min) | 0.0 | 0.0 |
| lineage | - | 1.0 (6 min) | 1.0 (4 min) | 1.0 (13 min) | 1.0 (63 min) | 1.0 (363 min) |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 5/host-week, single host, all sources

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 5.0 (2 min) | 5.0 (2 min) | 5.0 (1 min) | 5.0 (2 min) | 5.0 (2 min) | 5.0 (2 min) |
| v1_600s | 4.0 (2 min) | 4.0 (2 min) | 4.8 (1 min) | 4.0 (6 min) | 4.0 (31 min) | 4.0 (181 min) |
| fixed_600s | 5.0 (4 min) | 0.8 (4 min) | 1.8 (4 min) | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 4.8 (3 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.2 [1.0m] (1 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) |
| fixed_86400s | 2.0 (0 min) | 5.4 [4.0m] (1 min) | 4.4 [4.0m] (0 min) | 4.4 [4.0m] (0 min) | 4.4 [4.0m] (0 min) | 5.2 [4.0m] (0 min) |
| cusum | 4.6 (3 min) | 5.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 5.0 [4.0m] (0 min) |
| multiscale | 3.0 (0 min) | 0.2 (0 min) | 0.2 (0 min) | 0.2 (0 min) | 0.2 (0 min) | 0.2 (1 min) |
| lineage | 10.0 (2 min) | 10.0 (2 min) | 10.0 (1 min) | 10.0 (10 min) | 10.0 (60 min) | 10.0 (360 min) |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 5/host-week, single host, without sigma

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | 3.8 (2 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 3.8 (2 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) |
| fixed_86400s | 2.0 (0 min) | 5.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 5.0 [4.0m] (0 min) |
| cusum | 3.0 (0 min) | 5.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 5.0 [4.0m] (0 min) |
| multiscale | 3.0 (0 min) | 0.2 (0 min) | 0.2 (0 min) | 0.2 (0 min) | 0.2 (0 min) | 0.2 (1 min) |
| lineage | 10.0 (2 min) | 10.0 (2 min) | 10.0 (2 min) | 10.0 (11 min) | 10.0 (61 min) | 10.0 (361 min) |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 5/host-week, single host, without novelty

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | 1.0 (2 min) | 1.0 (3 min) | 1.0 (1 min) | 0.0 | 0.0 | 0.0 |
| fixed_600s | 3.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 3.4 (1 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) |
| fixed_86400s | 2.0 (0 min) | 5.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 5.0 [4.0m] (0 min) |
| cusum | 3.0 (0 min) | 5.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 5.0 [4.0m] (0 min) |
| multiscale | 3.0 (0 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.2 (1 min) |
| lineage | 5.0 (3 min) | 5.0 (3 min) | 5.0 (1 min) | 5.0 (3 min) | 5.0 (3 min) | 5.0 (3 min) |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 5/host-week, single host, without autoencoder

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | 5.0 (2 min) | 5.0 (2 min) | 5.0 (1 min) | 5.0 (2 min) | 5.0 (2 min) | 5.0 (2 min) |
| v1_600s | 4.0 (2 min) | 4.0 (2 min) | 4.8 (1 min) | 4.0 (6 min) | 4.0 (31 min) | 4.0 (181 min) |
| fixed_600s | 4.0 (3 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | 4.0 (2 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) | 1.0 [1.0m] (0 min) |
| fixed_86400s | 2.0 (0 min) | 5.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 5.0 [4.0m] (0 min) |
| cusum | 3.2 (1 min) | 5.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 4.0 [4.0m] (0 min) | 5.0 [4.0m] (0 min) |
| multiscale | 3.0 (0 min) | 0.2 (0 min) | 0.0 | 0.0 | 0.0 | 0.2 (1 min) |
| lineage | 5.0 (3 min) | 5.0 (3 min) | 5.0 (1 min) | 5.0 (3 min) | 5.0 (3 min) | 5.0 (3 min) |
| lineage_tree | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 5/host-week, split host, all sources

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 5.0 (2 min) | 5.0 (1 min) | 5.0 (2 min) | 5.0 (2 min) | 5.0 (2 min) |
| v1_600s | - | 4.0 (2 min) | 4.8 (1 min) | 4.0 (6 min) | 4.0 (31 min) | 4.0 (181 min) |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 1.0 [1.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [1.0m] (30 min) | 2.0 [1.0m] (0 min) |
| fixed_86400s | - | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 10.0 [9.0m] (0 min) | 13.0 [9.0m] (0 min) |
| cusum | - | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 10.0 [9.0m] (0 min) | 9.8 [5.8m] (0 min) |
| multiscale | - | 0.6 (2 min) | 0.4 (3 min) | 0.4 (17 min) | 0.4 (31 min) | 0.0 |
| lineage | - | 10.0 (2 min) | 10.0 (1 min) | 10.0 (10 min) | 10.0 (60 min) | 10.0 (360 min) |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 5/host-week, split host, without sigma

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 1.0 [1.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [1.0m] (30 min) | 2.0 [1.0m] (0 min) |
| fixed_86400s | - | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 10.0 [9.0m] (0 min) | 13.0 [9.0m] (0 min) |
| cusum | - | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 10.0 [9.0m] (0 min) | 9.8 [5.8m] (0 min) |
| multiscale | - | 0.4 (2 min) | 0.2 (1 min) | 0.2 (2 min) | 0.4 (31 min) | 0.0 |
| lineage | - | 10.0 (2 min) | 10.0 (2 min) | 10.0 (11 min) | 10.0 (61 min) | 10.0 (361 min) |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 5/host-week, split host, without novelty

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| v1_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 1.0 [1.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [1.0m] (30 min) | 2.0 [1.0m] (0 min) |
| fixed_86400s | - | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 10.0 [9.0m] (0 min) | 13.0 [9.0m] (0 min) |
| cusum | - | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 10.0 [9.0m] (0 min) | 9.8 [5.8m] (0 min) |
| multiscale | - | 0.4 (8 min) | 0.4 (3 min) | 0.2 (2 min) | 0.0 | 0.0 |
| lineage | - | 4.4 (3 min) | 4.4 (1 min) | 4.4 (3 min) | 4.4 (3 min) | 4.4 (3 min) |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Budget 5/host-week, split host, without autoencoder

| Accumulator | 1x in capture | original gaps | 1 min | 10 min | 1 h | 6 h |
|---|---|---|---|---|---|---|
| none | - | 5.0 (2 min) | 5.0 (1 min) | 5.0 (2 min) | 5.0 (2 min) | 5.0 (2 min) |
| v1_600s | - | 4.0 (2 min) | 4.8 (1 min) | 4.0 (6 min) | 4.0 (31 min) | 4.0 (181 min) |
| fixed_600s | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| fixed_3600s | - | 1.0 [1.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [2.0m] (0 min) | 2.0 [1.0m] (30 min) | 2.0 [1.0m] (0 min) |
| fixed_86400s | - | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 10.0 [9.0m] (0 min) | 13.0 [9.0m] (0 min) |
| cusum | - | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 9.0 [9.0m] (0 min) | 10.0 [9.0m] (0 min) | 9.8 [5.8m] (0 min) |
| multiscale | - | 0.4 (8 min) | 0.4 (3 min) | 0.4 (17 min) | 0.2 (0 min) | 0.0 |
| lineage | - | 4.6 (3 min) | 4.6 (1 min) | 4.6 (5 min) | 4.6 (15 min) | 4.6 (75 min) |
| lineage_tree | - | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
