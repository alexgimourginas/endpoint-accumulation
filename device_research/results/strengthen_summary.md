# research-strengthen: more OpTC units, named baselines, a fragmentation adversary

Branch summary. Pre-registered before any run in commit 0d4c085 (config/research.yaml optc.host_selection,
experiments.fragmentation, experiments.launch_conspicuousness; config/device.yaml prior_baselines). The lineage
method and its selection rule are unchanged. Every number below is copied from the results file named in its
section; unmasked detections, mean over 5 seeds, budgets in false alerts per host-week.

## Bottom line

- **The enlarged OpTC set reverses the OpTC picture.** With 15 units, no lineage candidate passes the
  pre-registered transfer test, the rule's fallback selects path/rule, and the selected lineage detects
  significantly fewer OpTC units than event-only (budget 2: 1.0 vs 7.0, difference -6.0 [-10.0, -2.0], sign test
  0/6, p=0.031). The sources variants match event-only (7.0) but were not selected. The hybrid (event-only OR
  lineage) keeps event-only's detections (7.0). On OpTC, lineage as selected is not a gain.
- **ATLASv2 is unchanged** and lineage still leads at budget 5 (10.0/16), but RBA (Uetz et al.) is a real
  competitor at low budgets: trailing RBA detects 5.0 at budget 2 (lineage 4.0; difference -1.0 [-3.0, 0.0], not
  significant) and holds 4.0 at 6 h gaps with no false alerts. RBA detects nothing on OpTC.
- **Fragmentation costs lineage its low-budget detections on ATLASv2** (budgets 1-2: 4.0 at k=1 to 1.0 from k=4)
  but little at budget 5 (10.0 to 9.2). Launches by services.exe and wmiprvse.exe are measured; Task Scheduler
  launches could not be identified on OpTC.

## 1. Enlarged OpTC set (optc_hosts.md, lineage_selection.md)

- Rule: a labeled malicious process, and the host's file on every train day (Sep 16-19) and test day (Sep 20-25).
  29 labeled hosts, 15 selected; 11 new hosts downloaded (22.63 GB), verified (110 of 110 files, size and gzip
  CRC). The earlier hosts that pass were kept from the cache (their rows are byte-identical to before).
- **0501 fails the rule** (no files on Sep 16-17) and leaves; it was scenario 2's initial host and a unit in every
  earlier OpTC result.
- Units: 15 (sc1: 0104, 0170, 0201, 0205, 0255, 0321, 0355, 0402, 0419, 0462; sc2: 0069, 0203, 0358; sc3: 0051,
  0351). The 10 new units have 1-2 observable labeled processes each, and 12 of the 15 units are a single step
  (fragmentation.md).
- Cache: 709,653 process creations (was 330,015). Evidence recomputed for all 5 seeds; nothing could be reused,
  because Sigma weights, novelty memory, the autoencoder and the calibrators are fitted on all hosts' calibration
  days together. Autoencoder seeds ran 3 in parallel with 4 TensorFlow threads each (about 1.5 h per seed).
  device_research.verify_caches: 27 of 27 checks passed.
- **Selected variant changes: sources/os -> path/rule.** Transfer excess of every candidate on the enlarged set is
  4.09 (sources/os) to 8.09 (top_m3/rule) episodes against a limit of 1.0, so none is feasible; the selection code
  then chooses among all candidates by probe length (path/rule, 9.33). That fallback has been in the selection
  code since its first commit (a658d78, 2026-10-26, before any test result) but is not stated in the config
  comment. The limit is a fixed number of episodes, while the held-out host-weeks roughly tripled; the rule was
  not changed. ATLASv2's selection (path/os) is unchanged.

## 2. Named prior-work baselines (hybrid_summary.md, bootstrap.md, variant_table.md)

RBA after Uetz et al. (arXiv 2609.02465, CATS @ 628cf48, reimplemented: rule level + accumulation 1 min + variety
1 h, weights 0.15/0.30/0.55 from the paper's mean optimised weights; trailing = causal, centred = CATS default
charged a 1800 s decision delay) and NODLINK-style decay (eps 0.8 per 10 s window). Deviations in
device_research/prior_baselines.py.

| Detector | ATLASv2 1x B2 /16 | ATLASv2 worst gap B2 | ATLASv2 1x B5 | OpTC 1x B2 /15 | OpTC 1x B5 | OpTC FA B5 |
|---|---|---|---|---|---|---|
| event-only | 0.4 | 0.4 (60) | 5.0 | 7.0 | 8.0 | 2.1 |
| RBA, trailing | 5.0 (+1.0m) | 4.0 (60) | 6.0 (+1.0m) | 0.0 | 0.0 | 0.0 |
| RBA, centred +30 min | 2.0 (+2.0m) | 4.0 (60) | 2.0 (+2.0m) | 0.0 | 1.0 | 0.0 |
| NODLINK-style | 1.0 (+2.0m) | 0.0 (60) | 4.4 (+2.0m) | 2.4 | 2.6 | 1.7 |
| lineage (selected) | 4.0 | 4.0 (60) | 10.0 | 1.0 | 1.2 | 0.7 |
| hybrid | 4.0 | 4.0 (60) | 7.6 | 7.0 | 7.0 | 0.8 |

(hybrid_summary.md; `(+x m)` = detections inside an alert already open from benign activity.)

Paired bootstrap, lineage minus detector, 95% intervals (bootstrap.md):

- ATLASv2 1x/B2: RBA trailing -1.0 [-3.0, 0.0] (0/1, p=1.000); NODLINK 3.0 [0.0, 6.9] (3/0, p=0.250).
- ATLASv2 1x/B5: RBA trailing 4.0 [0.9, 7.5] * (5/1, p=0.219); RBA centred 8.0 [5.3, 11.1] * (8/0, p=0.008);
  NODLINK 5.6 [2.5, 9.2] * (6/0, p=0.031).
- ATLASv2 gap 6 h/B2: RBA trailing and RBA centred detect 4.0 [0.9, 7.5], the same as lineage; NODLINK 0.0.
- OpTC 1x/B2: event-only -6.0 [-10.0, -2.0] * (0/6, p=0.031); hybrid -6.0 [-10.0, -2.0] * (0/6, p=0.031);
  RBA 1.0 [0.0, 3.0]; NODLINK -1.4 [-4.2, 0.8].
- OpTC 1x/B5: event-only -6.8 [-10.8, -2.8] * (1/7, p=0.070); hybrid -5.8 [-9.8, -2.0] * (1/6, p=0.125).

Every lineage variant on the enlarged OpTC set (variant_table.md): only sources/rule and sources/os reach 7.0 at
budgets 1-2 (8.0 at budget 5, with 9.9 and 3.0 false alerts per host-week); path and top-m variants detect 0.2-1.0
at budgets 1-2.

## 3. Fragmentation adversary (fragmentation.md, figures/fig_e_fragmentation.png)

Score level only: pieces 2..k of each attack lose every parent link to outside the piece; evidence and timing
unchanged; recorded timing; thresholds unchanged. Detectors that do not use links are flat by construction.

| Dataset, budget | lineage k=1 | k=2 | k=3 | k=4..7 | hybrid k=1 | hybrid max k |
|---|---|---|---|---|---|---|
| ATLASv2, B1 | 4.0 | 4.0 | 2.0 | 1.0 | 4.0 | 1.0 |
| ATLASv2, B2 | 4.0 | 4.0 | 2.0 | 1.0 | 4.0 | 1.0 |
| ATLASv2, B5 | 10.0 | 10.0 | 9.2 | 9.2 | 7.6 | 5.0 |
| OpTC, B1 | 1.0 | 1.0 | 0.0 | - | 7.0 | 7.0 |
| OpTC, B5 | 1.2 | 1.2 | 0.4 | - | 7.0 | 7.0 |

ATLASv2 units have 1-7 steps; OpTC units 1-3, so OpTC stops at k=3.

## 4. How conspicuous OS-root launches are (fragmentation.md)

Share of processes with points > 0 from any source:

| Dataset | Parent | Benign | Attack |
|---|---|---|---|
| ATLASv2 | Task Scheduler host | 0.000 (206 processes) | none |
| ATLASv2 | services.exe | 0.418 (601) | 0.500 (2) |
| OpTC | services.exe | 0.008 (34130) | none |
| OpTC | wmiprvse.exe | 1.000 (5) | 1.000 (7) |

On OpTC no process could be attributed to the Task Scheduler: the Schedule svchost started before the recording,
so its command line is not in the data. ATLASv2 has no WMI launches and no attack launched by the Task Scheduler.

## 5. What this changes in the paper

- The OpTC claim from device-v2-harden ("lineage at least matches event-only") does not hold on the enlarged set
  under the pre-registered selection; report it as a negative result, with the variant table showing that the
  sources variants would have matched event-only and the hybrid as the configuration that does not lose
  detections.
- RBA must be reported next to lineage on ATLASv2: at budget 2 it detects more (not significant) and is as
  timing-robust at 6 h gaps; lineage's advantage is at budget 5. RBA does not transfer to OpTC.
- Fragmentation is the main attack on lineage; its cost at budgets 1-2 is large on ATLASv2. Launching via WMI is
  conspicuous on OpTC; scheduled-task launches were inconspicuous on ATLASv2 and unmeasurable on OpTC.

## Disclosed choices and limitations

- The selection fallback (choose from all when none is feasible) was in code before testing but not in the config
  text; the transfer limit is an absolute count that does not scale with held-out host-weeks.
- 0501 left the OpTC set by the rule; 10 of 15 OpTC units are one or two processes.
- RBA and NODLINK are reimplementations with documented deviations; the centred RBA is charged a 30 min delay.
- Fragmentation cuts links without changing evidence; re-parenting would change novelty keys in reality.
- OpTC autoencoder evidence used 4 TensorFlow threads per process.
- The earlier OpTC files (optc_*.md, cost.md, failure_analysis.md, h2_lineage_miss.md) were not rerun and still
  describe the 5-host set.
