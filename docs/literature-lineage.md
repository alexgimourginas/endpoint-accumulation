# Lineage-scoped alert accumulation: prior art

Written 2026-10-28 for the device-layer paper, before claiming novelty for lineage-scoped accumulation of
calibrated evidence. Companion to docs/device/literature-cusum.md (time-based vs event-driven forgetting, Kang et al.).
Verification level per item: **read** (relevant text read), **partial** (abstract, summary or excerpts of the
full text), **cited** (only seen described elsewhere). Recheck everything below "read" before citing it.

## Bottom line

- Propagating suspicion along process ancestry is **not new**. NoDoze (NDSS 2019) propagates anomaly scores
  through provenance graphs so that a child of a suspicious process looks more suspicious; an Acronis patent
  (US11609988B2) aggregates suspicion along process chains and kills the tree at a threshold; Elastic ships
  rules that correlate several alerts from one process tree; RapSheet (S&P 2020) scopes EDR alerts by provenance.
- What we have not found, and can claim if the results hold:
  1. accumulation of **calibrated multi-source evidence** (rules, novelty, reconstruction error turned into
     benign-calibrated points) **along the ancestor path with no time decay**, with a **fixed OS-defined root
     set** that stops inheritance at session and service hosts;
  2. evaluation **at a fixed false-alert budget per host-week** set by leave-one-day-out calibration, against
     window, decay and CUSUM accumulators, under **adversarial timing (1 min to 24 h gaps) and host splitting**,
     on two datasets, with masking reported;
  3. the measured finding that time-window accumulators are evaded by stretching and masked by benign bursts,
     while lineage scoring is invariant to delay by construction and loses only to lineage breaks and splitting.
- Frame lineage scoping as a known idea (provenance-aware triage) applied to the accumulation step under a
  budget, not as a new detection primitive.

## Close prior art (cite and position against)

| Work | Level | What it does | How ours differs |
|---|---|---|---|
| Hassan, Guo, Bates et al. **NoDoze**: Combatting Threat Alert Fatigue with Automated Provenance Triage. NDSS 2019 | partial | For each existing alert, builds its provenance (dependency) graph, scores events by rarity in the enterprise's history, and diffuses scores to neighbours ("a process started by a suspicious process should be more suspicious") to rank alerts | Triage of alerts that already fired, over the full provenance graph (files, sockets); we decide when to alert, along process ancestry only, at a fixed budget, and evaluate timing evasion. **Closest academic idea**: cite as the origin of suspicion propagation along causality |
| Hassan, Bates, Marino. **RapSheet**: Tactical Provenance Analysis for EDR Systems. IEEE S&P 2020 | partial | Builds tactical provenance graphs that link EDR alerts by causal (provenance) dependency and scores them with MITRE tactic ordering; integrated in Symantec EDR | Alert-level graph and kill-chain-order scoring; we accumulate per-process calibrated evidence (not only rule alerts) on the ancestor path and evaluate under budget and delay. **Close**: also argues causality beats time for correlating alerts |
| Acronis, US11609988B2 "Systems and methods for detecting malicious behavior in process chains" (priority 2018-09-28) | partial (description verbatim, claims via summary) | Scores suspicion per process along parent-child, injector and thread relations; descendants of a suspicious process are prime suspects, with weight falling with distance; levels aggregated "until enough information is obtained"; at a threshold the process tree is killed, suspended or quarantined and snapshots restored | Same core idea of chain-scoped suspicion. Differences: no calibrated multi-source evidence, no root set (we found no session/service-host roots), no false-alert budget, no timing study. **Flag: closest industrial prior art; check the claims before any patent-like statement** |
| Elastic Security Labs, "Prioritizing Alerts Triage with Higher-Order Detection Rules" (Apr 2026) and the rule "Multiple Elastic Defend Alerts from a Single Process Tree" | read (blog) | Alert-on-alert correlation grouped by process ancestry (`process.Ext.ancestry`) and host: fires when at least 3 distinct processes of one tree raise at least 2 distinct rules; higher-order rules can feed entity risk scores | Counting distinct alerts in a tree, no scores, no budget calibration; rule window not stated in the post. **Close in deployment practice**: cite to show lineage-scoped correlation is used in industry |
| CrowdStrike, US20210037027A1 "Malicious incident visualization" (priority 2019-08-02) | partial | Pattern scores (surprisal of pattern frequency) summed per host over a time interval into an incident score; an incident starts when the score exceeds a threshold and ends when it falls below | Host- and time-window-scoped, not lineage-scoped; the process tree is only drawn. Useful as an industry example of the time-window accumulation we show is evadable |
| CrowdStrike, US20190266323A1 "suspicious activity patterns based on ancestry relationship" (abandoned) | partial | Matches a trigger command as a given-generation descendant of an ancestry command (checks up to great-grandparent) | Ancestry as a pattern-matching feature, no accumulation |

## Related, less close

| Work | Level | Relevance |
|---|---|---|
| Milajerdi et al. **HOLMES**: Real-time APT detection through correlation of suspicious information flows. IEEE S&P 2019 | partial | Correlates suspicious information flows into a high-level scenario graph of APT stages; causal rather than temporal correlation, but over information flow and TTP stages, not budgeted per-process evidence |
| Liu et al. **PrioTracker**: Towards a timely causality analysis for enterprise security. NDSS 2018 | partial | Prioritises forward/backward causality tracking by rareness; investigation, not detection |
| Han et al. **UNICORN**: Runtime provenance-based detector for APTs. NDSS 2020 | cited | Whole-graph provenance sketches over long horizons, explicitly against slow attacks; graph-level anomaly detection, not per-lineage accumulation |
| Splunk Enterprise Security, risk-based alerting (docs) | read (docs) | The industry baseline we model as fixed-window accumulation: per-entity (asset, identity) risk summed over a time window and alerted at a threshold; the docs show scores dropping out of the window |
| SentinelOne Storyline (vendor docs) and behaviour-scoring patents (e.g. US12026257B2) | cited | Attribution of events to process trees ("connects the dots") and stateful behaviour scoring; lineage as context, scoring details not public |
| Kang, Caballero, Song DIMVA 2007; Jung et al. S&P 2004 | read (see literature-cusum.md) | Time-based vs event-driven forgetting and slow/distributed evasion, in scan detection |
| Recent alert-correlation surveys (e.g. multi-step attack detection, Wiley S&P 2026) | cited | State that fixed time windows are the main evasion route for low-and-slow attacks; none evaluates lineage scoping at a budget |
| SoK: Timestamps are not a time model (arXiv 2610.35151) | cited | Notes provenance detectors state no clock-error bound; relevant to our cross-host clock slack |

## What to check before submission

- Acronis US11609988B2 and its parent (16/581,952): read the independent claims verbatim (Google claims tab or
  USPTO) and the "predefined calculation" for aggregation; confirm no time window and no root concept.
- NoDoze and RapSheet full texts: exact scoring and propagation equations, whether any time window bounds the
  graph, and whether either is evaluated at a fixed false-alarm budget.
- Elastic rule source on GitHub ("Multiple Elastic Defend Alerts from a Single Process Tree"): look-back window
  and the definition of `process.Ext.ancestry` (does it stop at session hosts?).
- Search DBLP for 2023-2026 RAID/ACSAC/CCS/USENIX/NDSS papers on "alert aggregation" + "process tree" or
  "lineage", and Google Patents for "process tree" + "risk score" + "accumulate" from Microsoft, Palo Alto,
  Trend Micro, Carbon Black.

## Sources

- NoDoze: https://www.ndss-symposium.org/ndss-paper/nodoze-combatting-threat-alert-fatigue-with-automated-provenance-triage ;
  PDF https://www.cs.virginia.edu/~hur7wv/papers/hassan-ndss19.pdf
- RapSheet: https://ieeexplore.ieee.org/abstract/document/9152771 ;
  https://experts.illinois.edu/en/publications/tactical-provenance-analysis-for-endpoint-detection-and-response-/
- Acronis US11609988B2: https://patents.google.com/patent/US11609988B2/en
- CrowdStrike US20210037027A1: https://patents.google.com/patent/US20210037027A1/en ;
  US20190266323A1: https://patents.google.com/patent/US20190266323A1/en
- Elastic: https://www.elastic.co/security-labs/higher-order-detection-rules
- HOLMES: https://arxiv.org/pdf/1810.01594
- PrioTracker: https://princeton.edu/~pmittal/publications/priotracker-ndss18
- UNICORN: https://www.ndss-symposium.org/wp-content/uploads/2020/02/24046.pdf
- Splunk RBA: https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.6/risk-based-alerting/risk-scoring-in-splunk-enterprise-security
- SentinelOne: https://www.sentinelone.com/blog/decrypting-sentinelone-detection-the-behavioral-ai-engine-in-real-time-cwpp
- Multi-step attack survey: https://onlinelibrary.wiley.com/doi/10.1002/spy2.70151 ; SoK timestamps: https://arxiv.org/html/2610.35151
