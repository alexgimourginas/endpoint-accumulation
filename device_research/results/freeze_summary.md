# research-freeze: summary

Last research branch before the paper; main is tagged `paper-results-v1` after it. No method, setting or selection
changed: one descriptive analysis was added (post hoc), four OpTC results still on the earlier 5-host set were
rerun on the 15-host set, and an existing behaviour of the selection code was stated in config. Every number below
is copied from the results file named with it.

## 1. Why lineage helps on ATLASv2 and not on OpTC (stratified.md; post hoc, descriptive)

Not pre-registered. Units are split by step count (step_merge_s, as in the sensitivity runs).

- **The datasets differ in shape.** ATLASv2 has 2 single-step and 14 multi-step units; OpTC has 12 single-step
  and 3 multi-step units.
- **ATLASv2: every detection is a multi-step unit.** No detector finds either single-step unit (h2-m4, h2-m5) at
  any budget. At budget 5 the selected lineage finds 10.0 of the 14 multi-step units, event-only 5.0. At
  budgets 1-2 lineage finds 4.0, and the hybrid's detections all come from its lineage side.
- **OpTC: event-only's detections are single processes with all three sources.** At budget 2, event-only finds
  5.0 of the 12 single-step units. In each of those detections the first labeled process with points has Sigma,
  novelty and autoencoder points together. The selected lineage (path/rule) finds 0.0 of them at budgets 1-2 and
  0.2 at budget 5. Every hybrid detection on OpTC comes from its event-only side.
- **The mechanism is the threshold, not the links.** The path/rule thresholds on OpTC are 215.0 / 214.7 / 185.1
  at budgets 1 / 2 / 5 (lineage_selection.md), above the fusion cap of 100 (config/device.yaml). So a single
  process can alert under path lineage only with points inherited from its ancestors, and a single-step unit
  rarely has them. The sources variants' thresholds (87.1 / 86.2 / 65.9-66.3) are below the cap, which is why
  they match event-only on OpTC (variant_table.md).
- **Multi-step OpTC units do not favour lineage either.** Of the 3, event-only finds 2.0 at budgets 1-2 and 3.0
  at budget 5; the selected lineage finds 1.0 (sc1@0201) at every budget.
- **Caveat.** Step count is confounded with the dataset (and with the labeling: most single-step OpTC units have
  1-2 labeled processes), so this explains the cross-dataset difference but does not isolate step count as a
  cause.

## 2. The hybrid's 8 missed OpTC units (failure_analysis.md)

The hybrid misses the same 8 of 15 units at budgets 1, 2 and 5.

- **No evidence (5 units: sc1@0355, sc1@0419, sc1@0462, sc2@0069, sc2@0358).** Each is a single labeled
  conhost.exe with no points from any source; its parent powershell.exe is not labeled. Event-only cannot fire.
  Lineage carries the parent's score (48.3-99.4), under half the hybrid's lineage threshold.
- **Weak evidence (sc2@0203).** A powershell.exe launched by wmiprvse.exe with 48.3 points (novelty and
  autoencoder, no Sigma) and its conhost.exe child: ratios 0.59 (event-only) and 0.23 (lineage) of the hybrid's
  thresholds at budget 2.
- **Evidence below both thresholds (sc3@0051, sc3@0351).** Most labeled processes have points (46.2 of 54;
  8.0 of 8), but at budget 2 the peaks reach 0.88 / 0.64 (sc3@0051) and 0.60 / 0.64 (sc3@0351) of the hybrid's
  event-only / lineage thresholds. Event-only alone at budget 5 (threshold 65.3) catches sc3@0051 (peak 71.4);
  the hybrid's event-only side gets half the budget and a threshold of 81.5, so it does not. That is the one
  unit between event-only 8.0 and hybrid 7.0 at budget 5 (hybrid_optc.md).
- **Contrast.** sc1@0402 is detected: its event-only peak is 1.22 times the hybrid's event-only threshold.

## 3. OpTC files rerun on the 15-host set

- **optc_profile.md:** event types, process creations, labels and the root rule on the 15 hosts' train days.
  On the 15 hosts' train days the root rule (same as ATLASv2) selects 14 roots: the 8 configured ones
  (config/research.yaml optc.lineage_roots, derived on the first five hosts) plus `idle`, `schtasks.exe`,
  `smss.exe`, `system`, `userinit.exe` and `winlogon.exe`. As pre-registered for the enlarged set, the configured
  roots were not re-derived, so every 15-host result with rule roots (including the selected path/rule) uses the
  8-root set. The file marks this MISMATCH; it is a disclosed limitation, not changed.
- **cost.md:** streaming accumulators on all 15 hosts, with a row for the selected variant (path, rule roots).
  1,413,216 process creations and terminations (709,653 updates for the accumulators that ignore terminations).
  Lineage path (OS roots): p50 2.80 us, p99 7.40 us, peak 2398 state items and 1232 KB on one host
  (sysclient0351); path with rule roots: p99 8.10 us, peak 1160 items and 701 KB. The 5-host run's largest host,
  sysclient0501 (3314 items), is no longer in the set.
- **failure_analysis.md:** section 2 above.

## 4. Selection fallback, disclosed

config/device.yaml (lineage.selection, step 4) now states what choose() in
device_research/experiments/lineage_selection.py has done since its first commit (a658d78, 2026-10-26): when no
candidate passes the transfer test, probe length and the tie-breaks run over all candidates. Behaviour unchanged.
On OpTC (15 hosts) no candidate passes (excess 4.09-8.09 against 1.0) and the fallback picks path/rule; on
ATLASv2 path/os passes and the fallback is not used.

## 5. Streaming lineage on the 15 hosts (lineage_eviction.md, rerun)

The exit grace derived on the 15 hosts' train days is still 122400 s (longest exit-to-child 122271 s over 168864
train links), equal to config, so the limits are unchanged. With them, streaming lineage equals batch on every
OpTC evaluation stream: 0 of 3548265 process-seed scores differ for each of path/sources x os/rule. With the
train-day stale limit of 2 days (not used) 139-373 differ, as on the 5-host set. On the continuous streams the
limits fire 22173 times (exit grace) and 434 times (stale), and no score differs from never forgetting.

## 6. Not rerun

Superseded 5-host OpTC files, kept as history: optc_evidence.md, optc_1x.md, optc_sensitivity.md,
optc_crosshost.md, harden_summary.md. h2_lineage_miss.md is ATLASv2 only.
