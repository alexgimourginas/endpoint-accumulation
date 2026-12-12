# Every lineage variant on both datasets

Unmasked detections (mean over 5 seeds) at 1x and at the worst fixed inter-step gap (single host), and false alerts per host-week (mean over hosts' total). Thresholds by leave-one-day-out per variant. The selected variant per dataset is marked; the selection used calibration days only. Reference rows: the other detectors with the same definitions, from hybrid_eval's per-seed outcomes.

## atlasv2 (of 16 units)

| Variant | 1x B1 | worst B1 | FA B1 | 1x B2 | worst B2 | FA B2 | 1x B5 | worst B5 | FA B5 |
|---|---|---|---|---|---|---|---|---|---|
| path/rule | 4.0 | 4.0 | 0.0 | 4.0 | 4.0 | 0.0 | 10.0 | 10.0 | 2.2 |
| top_m2/rule | 0.0 | 0.0 | 0.0 | 4.4 | 4.4 | 2.2 | 10.0 | 10.0 | 2.2 |
| top_m3/rule | 1.0 | 1.0 | 0.0 | 3.4 | 3.4 | 1.3 | 10.8 | 10.8 | 2.2 |
| top_m5/rule | 4.0 | 4.0 | 0.0 | 4.0 | 4.0 | 0.0 | 10.0 | 10.0 | 2.2 |
| sources/rule | 5.0 | 5.0 | 0.0 | 5.0 | 5.0 | 0.4 | 5.0 | 5.0 | 2.2 |
| path/os (selected) | 4.0 | 4.0 | 0.0 | 4.0 | 4.0 | 0.0 | 10.0 | 10.0 | 2.2 |
| top_m2/os | 0.0 | 0.0 | 0.0 | 4.4 | 4.4 | 2.2 | 10.0 | 10.0 | 2.2 |
| top_m3/os | 1.0 | 1.0 | 0.0 | 3.4 | 3.4 | 1.3 | 11.2 | 11.2 | 2.2 |
| top_m5/os | 4.0 | 4.0 | 0.0 | 4.0 | 4.0 | 0.0 | 10.0 | 10.0 | 2.2 |
| sources/os | 5.0 | 5.0 | 0.0 | 5.0 | 5.0 | 0.4 | 5.0 | 5.0 | 2.2 |
| reference: event-only | 0.0 | 0.0 | 0.0 | 0.4 | 0.4 | 0.4 | 5.0 | 5.0 | 2.2 |
| reference: fixed 1 h | 0.4 | 0.0 | 0.0 | 2.0 | 0.0 | 2.2 | 2.8 | 0.0 | 2.2 |
| reference: CUSUM | 1.0 | 0.0 | 0.0 | 1.6 | 0.0 | 1.7 | 2.6 | 0.0 | 2.2 |
| reference: RBA trailing | 4.0 | 4.0 | 0.0 | 5.0 | 4.0 | 0.0 | 6.0 | 4.0 | 0.0 |
| reference: RBA centred (+30 min) | 2.8 | 4.0 | 0.0 | 2.0 | 4.0 | 0.0 | 2.0 | 4.0 | 0.0 |
| reference: NODLINK-style | 0.0 | 0.0 | 0.0 | 1.0 | 0.0 | 2.2 | 4.4 | 1.8 | 2.2 |
| reference: hybrid (selected) | 4.0 | 4.0 | 0.0 | 4.0 | 4.0 | 0.0 | 7.6 | 7.6 | 2.2 |

## optc (of 15 units)

| Variant | 1x B1 | worst B1 | FA B1 | 1x B2 | worst B2 | FA B2 | 1x B5 | worst B5 | FA B5 |
|---|---|---|---|---|---|---|---|---|---|
| path/rule (selected) | 1.0 | 1.0 | 0.3 | 1.0 | 1.0 | 0.3 | 1.2 | 1.2 | 0.7 |
| top_m2/rule | 1.0 | 1.0 | 0.1 | 1.0 | 1.0 | 0.1 | 3.4 | 3.4 | 1.2 |
| top_m3/rule | 1.0 | 1.0 | 0.2 | 1.0 | 1.0 | 0.2 | 1.6 | 1.6 | 0.8 |
| top_m5/rule | 1.0 | 1.0 | 0.3 | 1.0 | 1.0 | 0.3 | 1.2 | 1.2 | 0.7 |
| sources/rule | 7.0 | 7.0 | 0.5 | 7.0 | 7.0 | 0.5 | 8.0 | 8.0 | 9.9 |
| path/os | 0.2 | 0.2 | 0.0 | 0.2 | 0.2 | 0.0 | 4.0 | 4.0 | 1.8 |
| top_m2/os | 1.0 | 1.0 | 0.1 | 1.0 | 1.0 | 0.1 | 8.4 | 8.4 | 1.8 |
| top_m3/os | 1.0 | 1.0 | 0.4 | 1.0 | 1.0 | 0.4 | 4.0 | 4.0 | 1.8 |
| top_m5/os | 0.2 | 0.2 | 0.0 | 0.2 | 0.2 | 0.0 | 4.0 | 4.0 | 1.8 |
| sources/os | 7.0 | 7.0 | 0.5 | 7.0 | 7.0 | 0.5 | 8.0 | 8.0 | 3.0 |
| reference: event-only | 7.0 | 7.0 | 0.5 | 7.0 | 7.0 | 0.5 | 8.0 | 8.0 | 2.1 |
| reference: fixed 1 h | 2.4 | 1.8 | 0.1 | 2.4 | 2.4 | 0.3 | 2.8 | 2.4 | 1.0 |
| reference: CUSUM | 0.6 | 0.6 | 0.0 | 2.4 | 2.4 | 0.6 | 3.8 | 2.6 | 1.4 |
| reference: RBA trailing | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| reference: RBA centred (+30 min) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 |
| reference: NODLINK-style | 1.4 | 1.4 | 0.3 | 2.4 | 1.8 | 0.7 | 2.6 | 2.6 | 1.7 |
| reference: hybrid (selected) | 7.0 | 7.0 | 0.6 | 7.0 | 7.0 | 0.7 | 7.0 | 7.0 | 0.8 |

