"""Scores ATLASv2 at 1x with calibrated evidence, three fusions, seven accumulators and three alert budgets."""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
import math

import numpy as np

from device_research import metrics
from device_research.experiments.v2_evidence_1x import load_events
from device_research.settings import REPO_ROOT, data_dir
from score.device import (accumulators, alerts, autoencoder, baselines, config, features, fusion,
                          novelty, sigma_layer)
from score.device.calibration import Calibrator, points, surprise


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "v2_calibrated_1x.json"
MD_FILE = RESULTS_DIR / "v2_calibrated_1x.md"
SOURCES = ["sigma", "novelty", "autoencoder"]
EVAL_PARTS = ["calibrate", "test_background", "attack"]


# DATA ------

def process_frame():
    """Return process creations in calibrate, test background, attack and train parts, time-ordered per stream."""
    ev = load_events()
    procs = ev[ev["event_id"] == 1].sort_values(["stream", "t", "record_id"], kind="stable")
    return procs


def spans_days(procs, part):
    """Return {host: days covered by that part's benign stream}."""
    g = procs[procs["part"] == part].groupby("host")["t"]
    return ((g.max() - g.min()) / 86400).to_dict()


# EVIDENCE ------

def sigma_raw(procs, ccfg, dcfg, train_host_weeks):
    """Return raw Sigma scores per process using rule weights from train fire rates only."""
    rcfg = dcfg["layer1_sigma"]["rules"]
    rules = sigma_layer.load_rules(data_dir() / rcfg["checkout_dir"] / rcfg["rules_subdir"], rcfg["statuses"])
    hits = sigma_layer.match_rules(sigma_layer.build_db(procs), rules)
    train_keys = set(procs.index[procs["part"] == "train"])
    train_fires = {rid: sum(1 for k in keys if k in train_keys) for rid, keys in hits.items()}
    scfg = ccfg["sources"]["sigma"]
    weights = sigma_layer.rule_weights(rules, train_fires, scfg["level_weights"], train_host_weeks,
                                       scfg["noisy_fires_per_host_week"])
    raw = sigma_layer.raw_scores(procs.index, hits, weights)
    noisy = {rid: {"train_fires": n, "weight": round(weights[rid], 3)} for rid, n in train_fires.items() if n}
    return np.array([raw[k] for k in procs.index]), {"rules_fired": len(hits), "down_weighted": noisy}


def novelty_raw(procs):
    """Return raw novelty per process: new keys against that host's train memory, learned online per stream."""
    memory = novelty.build_memory(procs[procs["part"] == "train"])
    raw = np.zeros(len(procs))
    pos = {k: i for i, k in enumerate(procs.index)}
    for stream, g in procs[procs["part"].isin(EVAL_PARTS)].groupby("stream", sort=False):
        scores = novelty.score_stream(g, memory[g["host"].iloc[0]])
        raw[[pos[k] for k in g.index]] = scores
    return raw


def autoencoder_raw(procs, acfg, l2cfg, seed):
    """Return reconstruction errors per process from a model trained on train processes only."""
    size = acfg["feature_size"]
    model = autoencoder.train(features.ae_matrix(procs[procs["part"] == "train"], size), seed, l2cfg)
    raw = np.zeros(len(procs))
    mask = procs["part"].isin(EVAL_PARTS).to_numpy()
    raw[mask] = autoencoder.errors(model, features.ae_matrix(procs[mask], size))
    return raw


def calibrated_points(raw, is_cal, cap, ccfg):
    """Convert raw scores to points against the calibrate-split distribution."""
    cal = Calibrator(raw[is_cal])
    return points(cal.p_values(raw), cap, ccfg["p_floor"], ccfg["p_zero"])


# ACCUMULATION ------

def accumulate(procs, evidence, ccfg, fcap):
    """Return {accumulator name: score per process}; every accumulator restarts on each stream."""
    acfg = ccfg["accumulators"]
    names = ["none", "v1_600s"] + [f"fixed_{w}s" for w in acfg["fixed_windows_s"]]
    scales = [f"decay_{h}s" for h in acfg["half_lives_s"]]
    out = {n: np.zeros(len(procs)) for n in names + scales + ["cusum"]}
    is_cal = (procs["part"] == "calibrate").to_numpy()
    k = max(acfg["cusum"]["k_min"], acfg["cusum"]["k_mult"] * float(evidence[is_cal].mean()))
    pos = np.arange(len(procs))
    for _, idx in procs.groupby("stream", sort=False).indices.items():
        if procs["part"].iloc[idx[0]] == "train":
            continue
        idx = pos[idx]
        t, e = procs["t"].to_numpy()[idx], evidence[idx]
        out["none"][idx] = accumulators.none(t, e)
        out["v1_600s"][idx] = accumulators.v1_decay(t, e, fcap)
        for w in acfg["fixed_windows_s"]:
            out[f"fixed_{w}s"][idx] = accumulators.fixed_window(t, e, w)
        for h in acfg["half_lives_s"]:
            out[f"decay_{h}s"][idx] = accumulators.decayed(t, e, h)
        out["cusum"][idx] = accumulators.cusum(e, k)
    # multi-timescale: each scale calibrated on calibrate processes, combined by the max surprise
    out["multiscale"] = np.max([surprise(Calibrator(out[s][is_cal]).p_values(out[s])) for s in scales], axis=0)
    for s in scales:
        del out[s]
    return out, k


# ALERTING ------

def thresholds(procs, scores, budgets, cal_host_weeks, dedup_s):
    """Return {budget: (threshold, allowed calibrate episodes)} set on the calibrate streams only."""
    cal = procs["part"].to_numpy() == "calibrate"
    streams_t, streams_s = [], []
    for host in sorted(procs["host"].unique()):
        m = cal & (procs["host"].to_numpy() == host)
        streams_t.append(procs["t"].to_numpy()[m])
        streams_s.append(scores[m])
    out = {}
    for b in budgets:
        allowed = math.floor(b * cal_host_weeks)
        out[b] = (alerts.budget_threshold(streams_t, streams_s, allowed, dedup_s), allowed)
    return out


def evaluate(procs, scores, thr, test_spans, dedup_s, days_per_week):
    """Return attack detection, time to detect, and false alerts per host-week on test background."""
    part, label = procs["part"].to_numpy(), procs["label"].to_numpy()
    t = procs["t"].to_numpy()
    res = {"attacks": {}, "hosts": {}}
    for capture in sorted(procs.loc[part == "attack", "capture_id"].unique()):
        m = (procs["capture_id"].to_numpy() == capture) & (label == "attack")
        start = t[m].min()
        hit = m & (scores >= thr)
        res["attacks"][capture] = {"detected": bool(hit.any()),
                                   "ttd_s": float(t[hit].min() - start) if hit.any() else None}
    for host, span in test_spans.items():
        m = (part == "test_background") & (procs["host"].to_numpy() == host)
        n = alerts.episodes(alerts.alert_times(t[m], scores[m], thr), dedup_s)
        res["hosts"][host] = n / span * days_per_week
    det = [a for a in res["attacks"].values() if a["detected"]]
    res["detected"] = len(det)
    res["median_ttd_min"] = float(np.median([a["ttd_s"] for a in det]) / 60) if det else None
    return res


def process_ap(procs, scores):
    """Return AP over observable attack processes against benign test processes."""
    m = procs["part"].isin(["test_background", "attack"]).to_numpy()
    return metrics.average_precision(scores[m], procs["label"].to_numpy()[m] == "attack")


# DIAGNOSTICS ------

def source_diagnostics(procs, pts):
    """Share of processes with non-zero points per source, by part and label."""
    out = {}
    groups = {"calibrate": procs["part"] == "calibrate", "test_background": procs["part"] == "test_background",
              "attack_procs": (procs["part"] == "attack") & (procs["label"] == "attack")}
    for src, p in pts.items():
        out[src] = {g: {"nonzero": float((p[m.to_numpy()] > 0).mean()), "mean": float(p[m.to_numpy()].mean())}
                    for g, m in groups.items()}
    return out


# AGGREGATION ------

def mean_std(vals):
    """Return {mean, std} of the non-missing values, or None."""
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    return {"mean": float(np.mean(vals)), "std": float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0}


def aggregate(runs):
    """Collapse per-seed results for one (fusion, accumulator, budget)."""
    first = runs[0]
    return {
        "detected": mean_std([r["detected"] for r in runs]),
        "median_ttd_min": mean_std([r["median_ttd_min"] for r in runs]),
        "fa_week": {h: mean_std([r["hosts"][h] for r in runs]) for h in first["hosts"]},
        "attack_detect_rate": {a: float(np.mean([r["attacks"][a]["detected"] for r in runs]))
                               for a in first["attacks"]},
        "threshold": mean_std([r["threshold"] for r in runs]),
    }


# REPORT ------

def fmt(x, digits=1):
    """Format a {mean, std} pair or a number."""
    if x is None:
        return "-"
    if isinstance(x, dict):
        return f"{x['mean']:.{digits}f} +/- {x['std']:.{digits}f}"
    return f"{x:.{digits}f}"


def write_markdown(report):
    """Write the summary tables."""
    s = report["setup"]
    lines = ["# Calibrated evidence and accumulators on ATLASv2 at 1x", "",
             f"Seeds {s['seeds']}. Calibration p_floor {s['p_floor']}, p_zero {s['p_zero']}. "
             f"Calibrate split covers {s['cal_host_weeks']:.3f} host-weeks, so budgets "
             + ", ".join(f"{b}/host-week allow {a} calibrate alerts" for b, a in s["allowed"].items())
             + f". Alerts within {s['dedup_s']} s on a host count once. Detection: any observable attack "
             "process at or above threshold. TTD from the first observable attack process.", "",
             "## Evidence sources (share of processes with non-zero points, mean over seeds)", "",
             "| Source | Calibrate | Test background | Attack processes | Mean pts on attack procs |", "|---|---|---|---|---|"]
    for src, d in report["source_diagnostics"].items():
        lines.append(f"| {src} | {d['calibrate']['nonzero']:.4f} | {d['test_background']['nonzero']:.4f} | "
                     f"{d['attack_procs']['nonzero']:.3f} | {d['attack_procs']['mean']:.1f} |")
    for fname, fres in report["fusions"].items():
        lines += ["", f"## Fusion: {fname}", "",
                  "| Accumulator | Budget | Detected /16 | Median TTD min | AP | FA/wk h1 | FA/wk h2 |",
                  "|---|---|---|---|---|---|---|"]
        for acc, ares in fres.items():
            for b, r in ares["budgets"].items():
                lines.append(f"| {acc} | {b} | {fmt(r['detected'])} | {fmt(r['median_ttd_min'])} | "
                             f"{fmt(ares['ap'], 3)} | {fmt(r['fa_week']['h1'])} | {fmt(r['fa_week']['h2'])} |")
    lines += ["", "## Allowlist baselines (no budget; they alert on anything unseen in train)", "",
              "| Baseline | Detected /16 | Median TTD min | AP | FA/wk h1 | FA/wk h2 |", "|---|---|---|---|---|---|"]
    for name, r in report["allowlists"].items():
        lines.append(f"| {name} | {r['detected']} | {fmt(r['median_ttd_min'])} | {r['ap']:.3f} | "
                     f"{r['hosts']['h1']:.1f} | {r['hosts']['h2']:.1f} |")
    budget = max(report["setup"]["budgets"])
    lines += ["", f"## Per-attack detection rate over seeds, additive fusion, budget {budget}/host-week", "",
              "| Attack | " + " | ".join(report["fusions"]["additive"]) + " |",
              "|---|" + "---|" * len(report["fusions"]["additive"])]
    for a in report["captures"]:
        cells = [f"{report['fusions']['additive'][acc]['budgets'][budget]['attack_detect_rate'][a]:.1f}"
                 for acc in report["fusions"]["additive"]]
        lines.append(f"| {a} | " + " | ".join(cells) + " |")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


# MAIN ------

def main():
    """Run every fusion x accumulator x budget over all seeds and write JSON and Markdown results."""
    dcfg = config.load()
    ccfg = dcfg["calibrated"]
    fcap = ccfg["fusion"]["cap"]
    dedup, dpw, budgets = ccfg["alert_dedup_s"], ccfg["days_per_week"], ccfg["budgets_per_host_week"]
    procs = process_frame()
    is_cal = (procs["part"] == "calibrate").to_numpy()
    train_hw = sum(spans_days(procs, "train").values()) / dpw
    cal_hw = sum(spans_days(procs, "calibrate").values()) / dpw
    test_spans = spans_days(procs, "test_background")
    print(f"{len(procs)} process creations; train {train_hw:.3f} and calibrate {cal_hw:.3f} host-weeks", flush=True)

    s_raw, sigma_info = sigma_raw(procs, ccfg, dcfg, train_hw)
    n_raw = novelty_raw(procs)
    fixed = {"sigma": calibrated_points(s_raw, is_cal, ccfg["sources"]["sigma"]["cap"], ccfg),
             "novelty": calibrated_points(n_raw, is_cal, ccfg["sources"]["novelty"]["cap"], ccfg)}
    print(f"Sigma and novelty done: {sigma_info['rules_fired']} rules fired", flush=True)

    runs, aps, diags, ks = {}, {}, [], {}
    seeds = dcfg["layer2_windows"]["seeds"]
    for seed in seeds:
        a_raw = autoencoder_raw(procs, ccfg["sources"]["autoencoder"], dcfg["layer2_windows"], seed)
        pts = dict(fixed, autoencoder=calibrated_points(a_raw, is_cal, ccfg["sources"]["autoencoder"]["cap"], ccfg))
        diags.append(source_diagnostics(procs, pts))
        stacked = np.column_stack([pts[s] for s in SOURCES])
        for fname in ccfg["fusion"]["methods"]:
            evidence = fusion.fuse(stacked, fname, fcap)
            accs, k = accumulate(procs, evidence, ccfg, fcap)
            ks.setdefault(fname, []).append(k)
            for acc, scores in accs.items():
                aps.setdefault((fname, acc), []).append(process_ap(procs, scores))
                for b, (thr, _) in thresholds(procs, scores, budgets, cal_hw, dedup).items():
                    r = evaluate(procs, scores, thr, test_spans, dedup, dpw)
                    r["threshold"] = thr if np.isfinite(thr) else None
                    runs.setdefault((fname, acc, b), []).append(r)
        print(f"seed {seed} done", flush=True)

    fusions = {}
    for (fname, acc, b), rs in runs.items():
        entry = fusions.setdefault(fname, {}).setdefault(acc, {"ap": mean_std(aps[(fname, acc)]), "budgets": {}})
        entry["budgets"][b] = aggregate(rs)
    allow = {}
    train = procs[procs["part"] == "train"]
    for name, key in (("allow_name", baselines.name_key), ("allow_pair", baselines.pair_key)):
        scores = np.array(baselines.alerts(procs, baselines.build(train, key), key), dtype=float)
        r = evaluate(procs, scores, 1.0, test_spans, dedup, dpw)
        r["ap"] = process_ap(procs, scores)
        allow[name] = r
    report = {
        "setup": {"seeds": seeds, "p_floor": ccfg["p_floor"], "p_zero": ccfg["p_zero"], "budgets": budgets,
                  "allowed": {b: math.floor(b * cal_hw) for b in budgets}, "cal_host_weeks": cal_hw,
                  "train_host_weeks": train_hw, "test_spans_days": test_spans, "dedup_s": dedup,
                  "cusum_k": {f: mean_std(v) for f, v in ks.items()}, "sigma": sigma_info},
        "captures": sorted(procs.loc[procs["part"] == "attack", "capture_id"].unique()),
        "source_diagnostics": {src: {g: {m: float(np.mean([d[src][g][m] for d in diags])) for m in ("nonzero", "mean")}
                                     for g in diags[0][src]} for src in SOURCES},
        "fusions": fusions,
        "allowlists": allow,
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
