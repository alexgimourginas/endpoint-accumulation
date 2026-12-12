# CUSUM and Sequential Change Detection in Intrusion Detection

What is already published, before the paper claims anything about CUSUM-style or event-driven accumulation, or about timing evasion. Written 2026-10-25 from a web search plus two papers read in full. Verification level per item: **read** (full text read), **abstract** (abstract or publisher page only), **cited** (only seen described by other papers). Recheck everything marked abstract or cited before citing it.

## Bottom line

- CUSUM for intrusion detection is old and well known in network DoS detection (2002 to 2006). It is not new as a detector.
- CUSUM-style change detection on a Windows host also exists (Canzanese, Kam, Mancoridis, SERE 2013), but on host behaviour features, not on fused alert evidence under an analyst alert budget.
- Timing evasion of windowed accumulation is published for scan detection: Jung et al. (S&P 2004) state that window-based scan detectors are evaded by lengthening the scan interval, and Kang, Caballero and Song (DIMVA 2007) classify detectors by how they forgive accumulated suspicion and show delayed probing evades the time-based kind. **So "slowing down evades time-window accumulation" is not our discovery.** Our claim must be narrower: a measured evaluation on real endpoint data at a fixed alert budget, for endpoint risk accumulation (RBA, decayed chains), plus host splitting.
- The same papers already describe event-driven forgetting (TRW) as resistant to slowing down but evadable by mixing in benign events, and propose a hybrid of event-driven and time-based forgetting. Any "CUSUM is timing-robust" or "combine event and time forgetting" claim is prior art in scan detection.
- One point that looks open, and is worth checking: on an endpoint, benign events keep arriving at a roughly steady rate, so a per-event forgetting term (S = max(0, S + e - k)) forgets in proportion to wall time. Slowing an attack down on a busy host lets more benign events in between, which is the TRW camouflage effect produced for free by normal activity. We have not found this stated for endpoint alert accumulation.
- In cyber-physical systems, stealthy attacks that keep a CUSUM statistic just under its threshold are a large literature (Cárdenas et al. ASIACCS 2011, Urbina et al. CCS 2016 and follow-ups). It is the closest analogue to "attacker who knows the accumulator", and Urbina et al. tie the evaluation to a false-alarm budget. Cite it as the methodological precedent for budget-fixed evaluation of stealthy attackers.

## Prior work

### CUSUM and sequential change detection for network attacks

| Work | Level | What it does | Relevance |
|---|---|---|---|
| Wang, Zhang, Shin. "Detecting SYN Flooding Attacks." IEEE INFOCOM 2002. Journal version: "Change-Point Monitoring for the Detection of DoS Attacks," IEEE TDSC 2004 | abstract | Non-parametric CUSUM on the SYN to FIN/RST balance at leaf routers | Canonical CUSUM in IDS. Aggregate statistic, no notion of an alert budget per host |
| Siris, Papagalou. "Application of Anomaly Detection Algorithms for Detecting SYN Flooding Attacks." IEEE Globecom 2004 | abstract | Compares an adaptive threshold with CUSUM; studies the trade-off between detection probability, false alarm ratio and detection delay | Early example of reporting detection delay against false alarms for CUSUM |
| Tartakovsky, Rozovskii, Blažek, Kim. "A Novel Approach to Detection of Intrusions in Computer Networks via Adaptive Sequential and Batch-Sequential Change-Point Detection Methods." IEEE Trans. Signal Processing 54(9), 2006 | abstract | Adaptive CUSUM and batch-sequential detectors for DoS, worms and port scans, with optimality results | Theory reference for CUSUM delay vs false alarm rate (ARL) |
| Jung, Paxson, Berger, Balakrishnan. "Fast Portscan Detection Using Sequential Hypothesis Testing." IEEE S&P 2004 | read | TRW: sequential probability ratio test on connection outcomes, driven by events, not time. States that fixed-window scan detectors are evaded by increasing the scan interval, that TRW is evaded by intermixing connections to known live servers, and that distributed scans are out of scope | Prior art for both our axes in scan detection: slowing down (time) and splitting across sources (space). Also prior art for event-driven forgetting |
| Kang, Caballero, Song. "Distributed Evasive Scan Techniques and Countermeasures." DIMVA 2007 | read (venue from file name, confirm) | Classifies scan detectors by "amnesty policy": positive-reward (evidence reduced by normal events, e.g. TRW), timeout-based (fixed windows, or lifetimes proportional to anomaly), no amnesty. Delayed probing evades timeout-based methods; distributed colluding scans (z-Scan) evade positive-reward methods. Proposes a hybrid of both and notes its false positive rate adds up | Closest conceptual prior art to our accumulator comparison. Our v1 chain, fixed windows and decayed sums are timeout-based; our CUSUM is positive-reward-like. Must be cited and positioned against |
| Weaver, Staniford, Paxson. "Very Fast Containment of Scanning Worms." USENIX Security 2004 | cited | TRW-style containment detecting scans at rates down to about one per minute | Shows a rate floor below which detection stops |
| Kuzmanovic, Knightly. "Low-Rate TCP-Targeted Denial of Service Attacks." ACM SIGCOMM 2003 | abstract | Low average rate DoS bursts that elude rate-based detection | General precedent for low-rate evasion |

### Change detection on hosts

| Work | Level | What it does | Relevance |
|---|---|---|---|
| Canzanese, Kam, Mancoridis. "Multi-channel Change-Point Malware Detection." IEEE SERE 2013. Patent US 9,853,997 (Drexel) | abstract | Per-channel change-point (CUSUM-type) detectors on host behaviour features, fused into a host diagnosis | Peer-reviewed host-level CUSUM. Different input (behaviour features, not rule and anomaly evidence) and no alert budget or timing adversary |
| "Detecting Compromised IoT Devices Using Autoencoders with Sequential Hypothesis Testing." arXiv 2404.13690 | abstract, preprint | Autoencoder scores fed into a sequential test per device | Close in spirit to our Layer 2 into a sequential accumulator, on IoT. Check status |

### Stealthy attacks against CUSUM in cyber-physical systems

| Work | Level | What it does | Relevance |
|---|---|---|---|
| Cárdenas, Amin, Lin, Huang, Huang, Sastry. "Attacks Against Process Control Systems: Risk Assessment, Detection, and Response." ACM ASIACCS 2011 | abstract | Model-based detection with CUSUM on process control; studies stealthy attacks designed against the detector | Same venue as our target. Precedent for attackers who know the detector and stay under its threshold |
| Urbina, Giraldo, Cardenas, Tippenhauer, Valente, Faisal, Ruths, Candell, Sandberg. "Limiting the Impact of Stealthy Attacks on Industrial Control Systems." ACM CCS 2016 | abstract (full text host refused connections) | Reviews physics-based detectors, proposes an impact metric for stealthy attacks tied to the allowed false alarm rate, finds proper combination and configuration of detectors limits impact | Methodological precedent for "evaluate a stealthy attacker at a fixed false alarm budget". Confirm from full text that stateful (CUSUM) vs stateless detectors is their comparison before saying so |
| Follow-up CPS work (CUSUM bias and threshold known to the attacker, moving-target thresholds, watermarking) | abstract | Attacker keeps the CUSUM statistic just below threshold; defenses randomise thresholds or add watermarks | Randomised thresholds are a candidate defense to mention, not to claim |

## Kang, Caballero, Song (DIMVA 2007): full reading

Read in full from the authors' copy (software.imdea.org). The PDF does not print the venue; DIMVA 2007 comes from the file name and still needs a DBLP check.

**Threat model.** An external attacker controls many source IP addresses (the paper points to botnets) and wants to complete a horizontal scan of an address space of size N, optionally within a time limit T, without being flagged. The defender runs a per-source scan detector plus scan suppression: once a source is flagged, all its further probes are dropped. The attacker is assumed to know the detector type and, for the window detector, its window w and threshold t.

**Detector classes ("amnesty policy").** Every detector accumulates a per-source anomaly score and needs some way to lower it, otherwise every source eventually crosses the threshold.
- Positive-reward: normal events lower the score. TRW is the example: each successful connection multiplies the likelihood ratio by a factor below 1, each failed one raises it. Leckie et al. is also placed here.
- Timeout-based: events expire. Either a uniform lifetime (fixed window counts, "Block Scan Detection", e.g. Snort, NSM) or a lifetime proportional to how anomalous the event is (Spice), the latter explicitly meant to resist delayed scans.
- No amnesty: the score only grows (classic Bro scan detection), so false positives grow with time.

**Metrics.** Instead of only accuracy and delay, they measure the attacker's cost to finish the scan undetected: the number of source addresses needed (alpha) and the completion time (T).

**Attacks.**
- Delayed scan: probe below the window detector's maximum rate t/w. With no time limit one source suffices; with a time limit the number of sources grows linearly with N.
- z-Scan: colluding sources share the live hosts already found and alternate probes to known live hosts with new probes, so TRW's likelihood ratio oscillates under its threshold. Sources needed grow only logarithmically in N. Worked example: a /8 with about 110 sources versus about 9.5 million for a naive distributed scan.
- Combined scan: z-Scan at a rate below the window detector's limit, split over subspaces.

**Hybrid design.** TRW and a window detector run independently in parallel, and a source flagged by either is blocked. The attacker's efficiency is bounded by whichever detector is better against its strategy: both z-Scan and delayed scan go back to linear cost in N. The combined scan still works but needs more sources the tighter the time limit. Stated limitation: two detectors to run, and their false positive rates add.

**Information hiding.** All-Positive Response (answer every probe as if a live host with an open port, via virtual honeypots) breaks z-Scan's knowledge of live hosts, making it about twice as costly as a naive scan against TRW.

**Evaluation.** Closed-form analysis plus numerical iteration over chosen parameters (for example a 30% live-host fraction, TRW detection and false-positive targets of 0.99 and 0.01, t = 10 probes, w = 600 time ticks). There is no real traffic, no measured false positive rate on benign data, and no empirical detection delay.

**What does not transfer to endpoints.**
- The unit and the attacker's cost. They count source addresses an attacker burns; on an endpoint the "source" is the compromised host itself, and the attacker cannot rotate it at will. The space axis on endpoints is several victim hosts each running part of the chain, which is closer to their parallel subspaces than to address rotation.
- Who creates the forgiving events. TRW's reward comes from events the attacker must generate itself (successful connections). An endpoint accumulator that forgets per event is forgiven by the host's own benign background, which keeps arriving whether or not the attacker acts. So their claim that positive-reward detectors resist delayed probing does not carry over: on a busy host, waiting longer brings more forgiving benign events for free.
- The evidence model. TRW has a two-hypothesis model with known per-event probabilities; endpoint evidence is heterogeneous (rules, first-seen novelty, reconstruction error) with no likelihood model, which is why we calibrate empirically.
- The response and success criterion. Scan suppression blocks automatically and the attacker's goal is a complete scan. Endpoint alerts go to a person under a fixed alert budget, and the attacker's goal is to finish a multi-step chain before being noticed, so the right metrics are detection and time to detect at a fixed number of false alerts per host-week.
- False alarms. They never measure them, and the hybrid's additive false positive rate is only noted. Our evaluation fixes the false alert budget on real benign data, which is exactly the part missing there.
- Known parameters. Their attacker knows w and t exactly. On endpoints we can model attacker knowledge levels, but thresholds set from the defender's own benign data are not public.
- Information hiding (fake responses) has an endpoint analogue in deception (honeytokens), which is outside our scope.

## What this means for our claims

- Do not claim: that timing evasion of windowed detectors is new, that CUSUM is new in IDS, or that combining event-driven and time-driven forgetting is new.
- Can claim, if the results hold: the first measured evaluation of time-stretching and host-splitting against endpoint risk accumulation (fixed windows, v1 decayed chain, multi-timescale decay, CUSUM) on real endpoint logs at a fixed false alerts per host-week budget; and an endpoint-specific finding about how benign background rate turns per-event forgetting into time forgetting, if we show it.
- Position the accumulator comparison explicitly against Kang, Caballero and Song's amnesty classes, and the budget-fixed evaluation against Urbina et al.

## Still to check before submission

- DBLP sweep of RAID, ACSAC, ASIACCS, ESORICS, DIMVA 2015 to 2026 for "CUSUM", "sequential", "change point" with "host", "endpoint", "EDR", "alert".
- Urbina et al. CCS 2016 full text (ACM DL) for the stateful vs stateless comparison.
- Cárdenas et al. ASIACCS 2011 full text for the exact CUSUM setup and stealthy attack definition.
- Canzanese et al. SERE 2013 full text: input features, whether any evasion is tested.
- Confirm Kang, Caballero, Song venue (DIMVA 2007, LNCS) in DBLP.

## Sources

- Wang, Zhang, Shin 2002: https://rtcl.eecs.umich.edu/rtclweb/assets/publications/2002/wang2002detecting.pdf ; TDSC 2004: https://rtcl.eecs.umich.edu/papers/publications/2004/hxw-changepoint.pdf
- Siris, Papagalou 2004: https://ics.forth.gr/sites/default/files/tnlfiles/publications/2004.Globecom.dos_detection.html
- Tartakovsky et al. 2006: https://members.cbio.mines-paristech.fr/~jvert/svn/bibli/local/Tartakovsky2006novel.pdf
- Jung et al. 2004: https://www.icir.org/vern/papers/portscan-oak04.pdf
- Kang, Caballero, Song: https://software.imdea.org/~juanca/papers/evasion_dimva07.pdf
- Kuzmanovic, Knightly 2003: https://www.eecis.udel.edu/~mills/teaching/eleg867b/dos/p75-kuzmanovic.pdf
- Canzanese et al. 2013: https://www.datafusionlab.org/publications/Canzanese_SERE_2013.pdf ; patent: https://patents.google.com/patent/US9853997
- IoT autoencoder + sequential testing: https://arxiv.org/pdf/2404.13690
- Cárdenas et al. 2011: https://users.soe.ucsc.edu/~alacarde/papers/asiaccs11.pdf
- Urbina et al. 2016: https://csrc.nist.gov/pubs/conference/2016/10/24/limiting-the-impact-of-stealthy-attacks-on-ics/final
- Stealthy attacks on CUSUM in CPS (overview found): https://www.researchgate.net/publication/309242563_CUSUM_and_Chi-squared_Attack_Detection_of_Compromised_Sensors
