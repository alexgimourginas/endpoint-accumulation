# device-v2-harden: what holds up, what does not

Branch summary, 2026-10-28. Method unchanged: lineage-scoped accumulation with OS roots, variant chosen by the
pre-registered calibration rule (ATLASv2 path/os, OpTC sources/os). Every number below comes from the committed
results files named in each section. The hybrid results were rerun with raw per-seed output and reproduced
the committed hybrid_*.json exactly.

## 1. Statistics (bootstrap.md)

10,000 resamples; ATLASv2 by attack (10 clusters, h1-mX and h2-mX together), OpTC by unit (5); false alerts by
host-day. Paired lineage-minus-detector differences, 95% intervals.

- ATLASv2: lineage detects significantly more than event-only and v1 chain at every budget and gap condition,
  and more than fixed 1 h and CUSUM once gaps are stretched (1 h, 6 h) and at budget 5. Against the 50/50 hybrid
  it is significantly better at budget 5. In the split-host condition at budgets 1-2 nothing is significant.
- OpTC: lineage beats fixed 1 h and CUSUM significantly at budgets 1-2 (1x, 1 h and 24 h gaps). Against event-only
  and v1 chain no difference is significant; event-only raises significantly more false alerts at budgets 2 and 5
  (by 0.5 and 0.9 per host-week).
- With 5 OpTC units and 10 ATLASv2 attacks the intervals are wide and no exact sign test reaches p < 0.05.
  The paper should report intervals, not just point estimates, and avoid "significantly better" for OpTC
  against event-only.

## 2. Fixed variants (variant_table.md)

- Timing invariance holds for every variant: worst-gap detections equal 1x detections in almost every cell.
- ATLASv2: every variant beats the windowed baselines at budgets 1-2. The selected path/os gives 4/16 at budgets
  1-2 and 10/16 at 5; sources would have given 5 at budgets 1-2 but only 5 at budget 5.
- OpTC: the conclusion depends on the variant. Path variants detect 1.0-1.4/5 at budgets 1-2, below event-only
  (3.0); only sources (either root set) reaches 3.0. top-m with OS roots reaches 4.0-4.6 at budget 5.
- So the claim "lineage at least matches event-only on OpTC" holds for the selected variant but not for every
  variant; the selection rule mattered there.

## 3. Synthetic mechanisms (synthetic_mechanisms.md, figures/synthetic_*.png)

All four asserted properties hold on controlled trees: (a) lineage score is identical at gaps from 1 min to 24 h
while window/decay/CUSUM scores change; (b) benign activity outside the chain leaves the chain's lineage score
unchanged while a 1 h host window grows sevenfold; (c) a once-suspicious explorer.exe taints up to 7,500
benign descendants without roots and none with OS roots; (d) a benign burst masks the 1 h window's detection while
lineage opens a new alert. These checks also run in the test suite (tests/test_mechanisms.py).

## 4. Failures (failure_analysis.md)

- ATLASv2 h2 (path/os): the chain is firefox -> payload.exe -> payload.exe with no Sigma hit and about 33 fused
  points per payload; the lineage peak (68-85) is 17-33 points under the budget-5 threshold and 118-135 under
  budgets 1-2. The browser link is cut at explorer.exe, as designed.
- OpTC sc3 on 0051 (sources/os): the attacker runs cmd.exe from inside lsass.exe (injection), an OS root, so those
  links are cut; Sigma hits reach their 50-point cap but novelty is 0 (known binaries) and the sources variant
  counts each source once, so the peak (69.8) stays 5.5 under the budget-5 threshold.
- OpTC sc3 on 0351: notepad++ -> gup -> ckfgw (update hijack) with no Sigma hit; the sources score is capped at
  novelty + autoencoder (48.5 here, 60 at most), below every OpTC threshold (75-88). On OpTC the selected variant
  needs a Sigma hit to alert at all.

## 5. Cost (cost.md, figures/cost_state_over_time.png)

Streaming versions (score.device.online) on the five OpTC hosts' full 10-day streams (330,015 creations,
658,017 creations + terminations), pure Python 3.11, with the lineage state limits below:

| Accumulator | p50 us | p99 us | Peak state items | Peak state KB |
|---|---|---|---|---|
| event-only | 0.4 | 0.4 | 0 | 0 |
| v1 chain | 1.0 | 4.0 | 13 | 2 |
| fixed 1 h | 0.5 | 0.6 | 260 | 29 |
| CUSUM | 0.5 | 0.6 | 1 | 0 |
| lineage path | 2.8 | 5.7 | 3,314 | 1,533 |
| lineage sources | 3.0 | 5.9 | 3,314 | 1,663 |

Lineage is about 6 times slower per update than the scalar accumulators and stays in single microseconds; it keeps
up to 3,314 process states per host (about 1.5 MB with its bookkeeping: touch order, exit times, live pids).

State limits and exactness (lineage_eviction.md, config/device.yaml lineage.online). The first streaming version
dropped a process's state at its own exit; on OpTC that was not exact (33 processes per run scored lower than
batch, by up to 187 points), because OpTC logs children whose parent link names a process that exited up to
34 h earlier. Now: parents are linked as in batch (GUID, or the live pid when Sysmon logs the zero GUID); an
exited process's state is kept for 122,400 s, the longest such delay on the train days, rounded up; a state
untouched for 7 days is dropped (the train days give 2 days, but their 2-4 day windows cannot show longer gaps
and OpTC test streams have one of 3.7 days; 7 was chosen after seeing that, and it is longer than any evaluation
stream). With these limits streaming equals batch for every process of every evaluation stream on both datasets
(5 seeds, path and sources, both root sets); on the continuous 10-day streams the limits change no score against
never forgetting, and the stale limit fires 167 times on OpTC, 0 on ATLASv2. Every detection result was rerun and
is byte-identical (detections come from the batch scores).

## 6. Prior art (docs/literature-lineage.md)

Suspicion propagation along process ancestry exists: NoDoze (NDSS 2019, alert triage over provenance), RapSheet
(S&P 2020, provenance-scoped EDR alerts), Acronis US11609988B2 (suspicion aggregated along process chains, tree
killed at a threshold) and Elastic's "multiple alerts from a single process tree" rule. Flag: the Acronis patent
is the closest industrial prior art; read its claims before any novelty statement. Our claim should be the
budgeted, timing-adversarial evaluation of calibrated evidence accumulated on the ancestor path with OS roots,
not lineage scoping itself.

## 7. Figures (figures/, data in figures/data/)

fig_a_detections_vs_gap, fig_b_detections_vs_budget (with bootstrap intervals), fig_c_masked_vs_unmasked,
fig_d_attack_lineage (ATLASv2 h1-m1), plus the four synthetic figures and the cost figure.
