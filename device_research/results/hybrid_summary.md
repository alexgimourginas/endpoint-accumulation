# Hybrid study: summary across ATLASv2 and OpTC

Units: ATLASv2 16 attack captures, OpTC 15 (scenario, host) pairs. Unmasked detections, mean over 5 seeds; `(+x m)` adds detections that fell inside an alert already open from benign activity. Worst gap: the lowest detection over fixed inter-step gaps (1 min to 6 h on ATLASv2, to 24 h on OpTC). FA: false alerts per host-week on benign test streams, mean over hosts.

Selected lineage: ATLASv2 path/os, OpTC path/rule.

## Budget 1/host-week

| Detector | ATLASv2 1x /16 | ATLASv2 worst gap | ATLASv2 split worst gap | ATLASv2 FA | OpTC 1x /15 | OpTC worst gap | OpTC FA |
|---|---|---|---|---|---|---|---|
| event-only | 0.0 | 0.0 (60) | 0.0 (60) | 0.0 | 7.0 | 7.0 (60) | 0.5 |
| v1 chain | 0.0 | 0.0 (60) | 0.0 (60) | 0.0 | 7.0 | 7.0 (60) | 0.5 |
| fixed 1 h | 0.4 | 0.0 (60) | 0.0 (60) | 0.0 | 2.4 | 1.8 (3600) | 0.1 |
| CUSUM | 1.0 | 0.0 (60) | 0.0 (60) | 0.0 | 0.6 | 0.6 (60) | 0.0 |
| RBA (Uetz et al.), trailing | 4.0 | 4.0 (60) | 4.0 (60) | 0.0 | 0.0 | 0.0 (60) | 0.0 |
| RBA (Uetz et al.), centred +30 min | 2.8 (+1.2m) | 4.0 (60) | 4.0 (60) | 0.0 | 0.0 | 0.0 (60) | 0.0 |
| NODLINK-style decay | 0.0 | 0.0 (60) | 0.0 (60) | 0.0 | 1.4 | 1.4 (60) | 0.3 |
| lineage (selected) | 4.0 | 4.0 (60) | 1.0 (60) | 0.0 | 1.0 | 1.0 (60) | 0.3 |
| lineage, other roots | 4.0 | 4.0 (60) | 1.0 (60) | 0.0 | 0.2 | 0.2 (60) | 0.0 |
| lineage + cross-host | 4.0 | 4.0 (60) | 4.0 (60) | 0.0 | 2.0 | 2.0 (60) | 0.3 |
| hybrid | 4.0 | 4.0 (60) | 1.0 (60) | 0.0 | 7.0 | 7.0 (60) | 0.6 |
| hybrid + cross-host | 4.0 | 4.0 (60) | 4.0 (60) | 0.0 | 7.0 | 7.0 (60) | 0.6 |

## Budget 2/host-week

| Detector | ATLASv2 1x /16 | ATLASv2 worst gap | ATLASv2 split worst gap | ATLASv2 FA | OpTC 1x /15 | OpTC worst gap | OpTC FA |
|---|---|---|---|---|---|---|---|
| event-only | 0.4 | 0.4 (60) | 0.4 (60) | 0.4 | 7.0 | 7.0 (60) | 0.5 |
| v1 chain | 1.2 | 1.2 (60) | 1.2 (60) | 2.1 | 7.0 | 7.0 (60) | 0.5 |
| fixed 1 h | 2.0 (+1.0m) | 0.0 (+1.0m) (60) | 0.0 (+2.0m) (60) | 2.1 | 2.4 | 2.4 (60) | 0.3 |
| CUSUM | 1.6 (+0.8m) | 0.0 (+2.6m) (60) | 0.2 (+5.6m) (600) | 1.7 | 2.4 | 2.4 (60) | 0.6 |
| RBA (Uetz et al.), trailing | 5.0 (+1.0m) | 4.0 (60) | 4.0 (60) | 0.0 | 0.0 | 0.0 (60) | 0.0 |
| RBA (Uetz et al.), centred +30 min | 2.0 (+2.0m) | 4.0 (60) | 4.0 (60) | 0.0 | 0.0 | 0.0 (60) | 0.0 |
| NODLINK-style decay | 1.0 (+2.0m) | 0.0 (60) | 0.0 (60) | 2.1 | 2.4 | 1.8 (60) | 0.7 |
| lineage (selected) | 4.0 | 4.0 (60) | 1.0 (60) | 0.0 | 1.0 | 1.0 (60) | 0.3 |
| lineage, other roots | 4.0 | 4.0 (60) | 1.0 (60) | 0.0 | 0.2 | 0.2 (60) | 0.0 |
| lineage + cross-host | 4.0 | 4.0 (60) | 4.0 (60) | 0.0 | 2.0 | 2.0 (60) | 0.3 |
| hybrid | 4.0 | 4.0 (60) | 1.0 (60) | 0.0 | 7.0 | 7.0 (60) | 0.7 |
| hybrid + cross-host | 4.0 | 4.0 (60) | 4.0 (60) | 0.0 | 7.0 | 7.0 (60) | 0.7 |

## Budget 5/host-week

| Detector | ATLASv2 1x /16 | ATLASv2 worst gap | ATLASv2 split worst gap | ATLASv2 FA | OpTC 1x /15 | OpTC worst gap | OpTC FA |
|---|---|---|---|---|---|---|---|
| event-only | 5.0 | 5.0 (60) | 5.0 (60) | 2.1 | 8.0 | 8.0 (60) | 2.1 |
| v1 chain | 4.0 | 4.0 (600) | 4.0 (600) | 2.1 | 8.0 | 8.0 (60) | 0.9 |
| fixed 1 h | 2.8 (+2.0m) | 0.0 (+1.0m) (60) | 0.0 (+2.0m) (60) | 2.1 | 2.8 | 2.4 (60) | 1.0 |
| CUSUM | 2.6 (+2.0m) | 0.0 (+4.0m) (60) | 0.0 (+9.0m) (60) | 2.1 | 3.8 | 2.6 (3600) | 1.4 |
| RBA (Uetz et al.), trailing | 6.0 (+1.0m) | 4.0 (60) | 4.0 (60) | 0.0 | 0.0 | 0.0 (60) | 0.0 |
| RBA (Uetz et al.), centred +30 min | 2.0 (+2.0m) | 4.0 (60) | 4.0 (60) | 0.0 | 1.0 | 0.0 (3600) | 0.0 |
| NODLINK-style decay | 4.4 (+2.0m) | 1.8 (600) | 1.8 (60) | 2.1 | 2.6 | 2.6 (60) | 1.7 |
| lineage (selected) | 10.0 | 10.0 (60) | 10.0 (60) | 2.1 | 1.2 | 1.2 (60) | 0.7 |
| lineage, other roots | 10.0 | 10.0 (60) | 10.0 (60) | 2.1 | 4.0 | 4.0 (60) | 1.8 |
| lineage + cross-host | 10.0 | 10.0 (60) | 10.0 (60) | 2.1 | 2.2 | 2.2 (60) | 0.7 |
| hybrid | 7.6 | 7.6 (60) | 5.2 (60) | 2.1 | 7.0 | 7.0 (60) | 0.8 |
| hybrid + cross-host | 7.6 | 7.6 (60) | 7.6 (60) | 2.1 | 7.0 | 7.0 (60) | 0.8 |

## Every variant tried and how it was chosen

| Variant | Where | How chosen |
|---|---|---|
| event-only, v1 chain (600 s), fixed windows 10 min / 1 h / 24 h, CUSUM, multi-timescale decay | device-v2-calibrated onward | fixed by design (window lengths, half-lives, CUSUM drift rule in config); not tuned on test |
| lineage path sum and lineage tree sum, data-driven roots | device-v2-lineage, device-v2-optc | roots from train days by the descendant-share / child-image rule; variants fixed by design |
| fixed OS root set | device-v2-hybrid | defined a priori (Windows session, logon and service hosts) |
| lineage path, top-m (m = 2, 3, 5), sources; each with rule or OS roots (10 candidates) | device-v2-hybrid | leave-one-day-out on calibration days with the rule in config/device.yaml lineage.selection, committed before evaluation (lineage_selection.md) |
| hybrid budget split, event share 0.0, 0.25, 0.5, 0.75, 1.0 | device-v2-hybrid | 0.5 fixed in config before testing; the others reported as a sweep only |
| cross-host link (lateral ports, 60 s window, 5 s clock slack) | device-v2-hybrid | fixed in config before testing |
| RBA (Uetz et al. CATS: rule level + accumulation 1 min + variety 1 h, weights 0.15/0.30/0.55; trailing and centred windows) and NODLINK-style decay (eps 0.8 per 10 s) | research-strengthen | pre-registered in config/device.yaml prior_baselines before any run; weights from the paper's mean optimised weights, not tuned here |

Selection on atlasv2: path/os; feasible candidates: path/rule, top_m2/rule, top_m3/rule, top_m5/rule, sources/rule, path/os, top_m2/os, top_m3/os, top_m5/os, sources/os.
Selection on optc: path/rule; feasible candidates: .
