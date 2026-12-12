# Artifact: Time-Scoped versus Lineage-Scoped Risk Accumulation

Code, configuration and frozen results for the paper "Time-Scoped versus Lineage-Scoped Risk Accumulation for Endpoint Alerting Under Timing and Structural Evasion" (ACM ASIA CCS 2027 submission).

## Layout

| Path | Contents |
|---|---|
| `score/device/` | Evidence sources (Sigma, novelty, autoencoder), benign calibration, fusion, every accumulator, streaming versions (`online.py`), lineage (`lineage.py`) |
| `score/device/v1/` | The prior composite endpoint model, ported unchanged; its 600 s chain is the "v1 chain" baseline |
| `device_research/` | Dataset loaders, leave-one-day-out evidence and thresholds, placement (timing and splitting), RBA and NODLINK-style reimplementations (`prior_baselines.py`), hybrid |
| `device_research/experiments/` | One script per results file |
| `device_research/results/` | Frozen results (Markdown and JSON) used in the paper, and the research figures with their data |
| `config/device.yaml`, `config/research.yaml` | Every setting, including the pre-registered host-selection rule, lineage selection rule, baseline settings and adversaries |
| `tests/device/` | Test suite, including the synthetic mechanism checks (`test_mechanisms.py`) and streaming-equals-batch checks |
| `paper_figures/make_figures.py` | Draws the paper's figures from `device_research/results/` |
| `docs/` | Prior-art notes and the OpTC release structure |

## Paper element to results file

| Paper | File in `device_research/results/` |
|---|---|
| Table 3, Figures 4 and 6 | `hybrid_atlasv2.json`, `hybrid_optc.json`, `hybrid_summary.md`, `bootstrap.json` |
| Table 4 (paired differences) | `bootstrap.md` |
| Table 5 (lineage variants) | `variant_table.md`, `lineage_selection.md` |
| Table 6 (source suppression) | `hybrid_atlasv2.md`, `hybrid_optc.md` (1x ablations) |
| Table 7 and streaming exactness | `cost.md`, `lineage_eviction.md` |
| Figure 5 (masking) | `hybrid_*.json` (sensitivity, budget 5, 1 h gaps) |
| Figure 7 and launch conspicuousness | `fragmentation.md` |
| Section 5.4 (step count, misses) | `stratified.md`, `failure_analysis.md` |
| Section 5.1 and the motivation | `v2_evidence_1x.md`, `v2_calibrated_1x.md`, `v1_on_atlasv2.json` |
| Appendix B | `synthetic_mechanisms.md` |
| Datasets | `optc_hosts.md`, `optc_profile.md`, `lineage_roots.md`, `lineage_breaks.md` |

The replay check of the deployed scoring service (`app_replay_check.md`) needs the full monitoring service, which is not part of this artifact; its frozen output is included.

## Data

The datasets are public and are not redistributed. Set `DATA_DIR` in `.env` (see `.env.example`) to a folder holding:

- ATLASv2 (Riddle, Westfall, Bates; arXiv:2401.01341) and the REAPr process labels (bitbucket.org/sts-lab/reapr-ground-truth).
- The corrected DARPA OpTC release (doi:10.57745/UXCWOC, CC BY 4.0) and its per-process ground truth. `device_research/loaders/optc.py` downloads the hosts chosen by the pre-registered rule.
- SigmaHQ rules at commit 05d1031f537e830b76da53bae2400c5814c89165 (`rules/windows/process_creation`).

`python -m device_research.verify_caches` checks the parsed caches. Rebuilding all OpTC evidence for five seeds takes about 7.5 hours on one desktop.

## Running

```
pip install -r requirements-research.txt -r requirements-dev.txt
pytest
python -m device_research.experiments.lineage_selection
python -m device_research.experiments.hybrid_eval atlasv2 optc
python -m device_research.experiments.bootstrap_stats
python -m device_research.experiments.fragmentation atlasv2 optc
python paper_figures/make_figures.py device_research/results <output folder>
```

Each experiment writes its Markdown and JSON file to `device_research/results/`.
