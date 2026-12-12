"""Scores ATLASv2 at 1x with v2 Layer 1 (Sigma), Layer 2 (Windows autoencoder), v1 Layer 3 and allowlists."""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
from collections import Counter

import numpy as np
import pandas as pd

from device_research import metrics
from device_research.loaders import atlasv2
from device_research.settings import REPO_ROOT, data_dir, load_config
from score.device import autoencoder, baselines, chain, config, features, sigma_layer


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "v2_evidence_1x.json"
MD_FILE = RESULTS_DIR / "v2_evidence_1x.md"
VARIANTS = ["L1", "L2", "L1+L2", "L1+L2+L3", "allow_name", "allow_pair"]
SEEDED = {"L2", "L1+L2", "L1+L2+L3"}


# DATA ------

def load_events():
    """Return every cached event with a part column: train, calibrate, test_background or attack."""
    frames = []
    for capture_id in atlasv2.capture_ids():
        df = atlasv2.load_stream(capture_id)
        if capture_id.endswith("-benign"):
            df["part"] = df["split"].replace({"test": "test_background"})
            df["stream"] = capture_id + "-" + df["split"]
        else:
            df["part"] = "attack"
            df["stream"] = capture_id
        frames.append(df)
    ev = pd.concat(frames, ignore_index=True)
    ev["t"] = ev["timestamp"].astype("int64") / 1e9
    return ev


# LAYER 1 ------

def run_sigma(ev, procs, cfg):
    """Return Layer 1 points per event and per-rule fire counts by part."""
    rcfg = cfg["rules"]
    rules = sigma_layer.load_rules(data_dir() / rcfg["checkout_dir"] / rcfg["rules_subdir"], rcfg["statuses"])
    hits = sigma_layer.match_rules(sigma_layer.build_db(procs), rules)
    pts = sigma_layer.layer1_points(procs.index, hits, rules, cfg["level_points"], cfg["cap"])
    l1 = pd.Series(0.0, index=ev.index)
    l1[list(pts)] = list(pts.values())
    by_id = {r["id"]: r for r in rules}
    fires = []
    for rule_id, keys in hits.items():
        sub = ev.loc[keys]
        counts = Counter(sub["part"])
        att = sub[sub["part"] == "attack"]
        fires.append({
            "id": rule_id, "title": by_id[rule_id]["title"], "level": by_id[rule_id]["level"],
            "train": counts["train"], "calibrate": counts["calibrate"],
            "test_background": counts["test_background"],
            "attack_capture_attack": int((att["label"] == "attack").sum()),
            "attack_capture_benign": int((att["label"] != "attack").sum()),
            "benign_total": counts["train"] + counts["calibrate"] + counts["test_background"],
        })
    summary = {
        "rules_in_folder": len(rules),
        "rules_evaluated": sum(1 for r in rules if not r["skipped"]),
        "skipped": dict(Counter(r["skipped"] for r in rules if r["skipped"])),
        "rules_fired": len(hits),
    }
    return l1, sorted(fires, key=lambda f: -f["benign_total"]), summary


# LAYER 2 ------

def run_layer2(ev, procs, cfg, seed):
    """Train on train processes, threshold on calibrate, return Layer 2 points per event."""
    size = cfg["feature_size"]
    train = procs[procs["part"] == "train"]
    calib = procs[procs["part"] == "calibrate"]
    evals = procs[procs["part"].isin(["test_background", "attack"])]
    model = autoencoder.train(features.matrix(train, size), seed, cfg)
    thr = autoencoder.threshold(autoencoder.errors(model, features.matrix(calib, size)), cfg["threshold_percentile"])
    pts = autoencoder.points(autoencoder.errors(model, features.matrix(evals, size)), thr, cfg["cap"])
    l2 = pd.Series(0.0, index=ev.index)
    l2[evals.index] = pts
    return l2, thr


# BASELINES ------

def run_allowlists(ev, procs, alert_points):
    """Return alert points per event for the name and pair allowlists built on train."""
    train = procs[procs["part"] == "train"]
    out = {}
    for name, key in (("allow_name", baselines.name_key), ("allow_pair", baselines.pair_key)):
        allow = baselines.build(train, key)
        s = pd.Series(0.0, index=ev.index)
        s[procs.index] = np.where(baselines.alerts(procs, allow, key), alert_points, 0.0)
        out[name] = s
    return out


# COMPOSITE ------

def composite(ev, l1, l2, cap):
    """Return event scores for L1, L2, L1+L2 and L1+L2+L3 (chain per stream, never across captures)."""
    l3 = pd.Series(0.0, index=ev.index)
    suspicion = np.maximum(l1, l2)
    for _, idx in ev.groupby("stream").groups.items():
        l3[idx] = chain.chain_points(ev.loc[idx, "t"].to_numpy(), suspicion[idx].to_numpy())
    return {
        "L1": l1,
        "L2": l2,
        "L1+L2": np.minimum(l1 + l2, cap),
        "L1+L2+L3": np.minimum(l1 + l2 + l3, cap),
    }


# EVALUATION ------

def process_table(ev):
    """Return one row per evaluated process: capture, host, part and label."""
    evals = ev[ev["part"].isin(["test_background", "attack"]) & ev["process_guid"].notna()]
    rank = evals["label"].map({"benign": 0, "unobservable": 1, "attack": 2})
    procs = (evals.assign(rank=rank).groupby(["stream", "process_guid"])
             .agg(host=("host", "first"), part=("part", "first"), capture=("capture_id", "first"),
                  rank=("rank", "max"), created=("event_id", lambda e: bool((e == 1).any()))))
    procs["label"] = procs["rank"].map({0: "benign", 1: "unobservable", 2: "attack"})
    return procs


def evaluate(ev, scores, ptab, spans, tiers, days_per_week):
    """Return AP, per-attack recall and false alerts per host per week for one variant."""
    evals = ev.loc[ev["part"].isin(["test_background", "attack"]) & ev["process_guid"].notna()]
    proc_score = scores[evals.index].groupby([evals["stream"], evals["process_guid"]]).max()
    t = ptab.assign(score=proc_score.reindex(ptab.index).fillna(0.0))
    t = t[t["label"] != "unobservable"]
    pos = t["label"] == "attack"
    out = {"ap": metrics.average_precision(t["score"], pos), "attacks": {}, "hosts": {}}
    for capture, g in t[t["part"] == "attack"].groupby("capture"):
        gp = g["label"] == "attack"
        out["attacks"][capture] = {
            "observable": int(gp.sum()),
            "medium_plus": metrics.recall_at(g["score"], gp, tiers["medium"]),
            "high_plus": metrics.recall_at(g["score"], gp, tiers["high"]),
        }
    for host, g in t[t["part"] == "test_background"].groupby("host"):
        out["hosts"][host] = {
            "fa_week_medium_plus": metrics.alerts_per_week(g["score"], tiers["medium"], spans[host], days_per_week),
            "fa_week_high_plus": metrics.alerts_per_week(g["score"], tiers["high"], spans[host], days_per_week),
        }
    return out


def mean_std(runs):
    """Average numeric leaves over seed runs as {mean, std}."""
    first = runs[0]
    if isinstance(first, dict):
        return {k: mean_std([r[k] for r in runs]) for k in first}
    vals = [v for v in runs if v is not None]
    if not vals:
        return None
    return {"mean": float(np.mean(vals)), "std": float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0}


# REPORT ------

def val(x, digits=3):
    """Format a value or a {mean, std} pair."""
    if x is None:
        return "-"
    if isinstance(x, dict):
        return f"{x['mean']:.{digits}f} +/- {x['std']:.{digits}f}"
    return f"{x:.{digits}f}"


def write_markdown(report):
    """Write the summary tables."""
    v = report["variants"]
    lines = ["# v2 evidence layers on ATLASv2 at 1x", "",
             f"Sigma rules: SigmaHQ commit {report['sigma']['commit']}, {report['sigma']['summary']['rules_evaluated']} "
             f"of {report['sigma']['summary']['rules_in_folder']} process_creation rules evaluated, "
             f"{report['sigma']['summary']['rules_fired']} fired anywhere. L2 seeds: {report['seeds']}. "
             "Tiers: Medium+ >= 35, High+ >= 60. Allowlists alert at 100.", "",
             "## Overall (pooled test processes, unobservable excluded)", "",
             "| Variant | AP | Med+ recall | High+ recall | h1 FA/wk Med+ | h2 FA/wk Med+ | h1 FA/wk High+ | h2 FA/wk High+ |",
             "|---|---|---|---|---|---|---|---|"]
    for name in VARIANTS:
        r = v[name]
        lines.append(f"| {name} | {val(r['ap'])} | {val(r['pooled']['medium_plus'])} | {val(r['pooled']['high_plus'])} | "
                     f"{val(r['hosts']['h1']['fa_week_medium_plus'], 1)} | {val(r['hosts']['h2']['fa_week_medium_plus'], 1)} | "
                     f"{val(r['hosts']['h1']['fa_week_high_plus'], 1)} | {val(r['hosts']['h2']['fa_week_high_plus'], 1)} |")
    lines += ["", "## Medium+ / High+ recall per attack (observable attack processes)", "",
              "| Attack | Obs | " + " | ".join(VARIANTS) + " |", "|---|---|" + "---|" * len(VARIANTS)]
    for capture in report["captures"]:
        obs = v["L1"]["attacks"][capture]["observable"]
        cells = []
        for name in VARIANTS:
            a = v[name]["attacks"][capture]
            m, h = a["medium_plus"], a["high_plus"]
            m = m["mean"] if isinstance(m, dict) else m
            h = h["mean"] if isinstance(h, dict) else h
            cells.append(f"{m:.2f} / {h:.2f}")
        lines.append(f"| {capture} | {obs} | " + " | ".join(cells) + " |")
    lines += ["", f"## Top {len(report['sigma']['top_benign'])} Sigma rules by benign fire count", "",
              "| Rule | Level | Train | Calibrate | Test bg | Attack procs | Benign in captures |",
              "|---|---|---|---|---|---|---|"]
    for f in report["sigma"]["top_benign"]:
        lines.append(f"| {f['title']} | {f['level']} | {f['train']} | {f['calibrate']} | {f['test_background']} | "
                     f"{f['attack_capture_attack']} | {f['attack_capture_benign']} |")
    lines += ["", "## Every Sigma rule that fired", "",
              "| Rule | Level | Train | Calibrate | Test bg | Attack procs | Benign in captures |",
              "|---|---|---|---|---|---|---|"]
    for f in report["sigma"]["fired"]:
        lines.append(f"| {f['title']} | {f['level']} | {f['train']} | {f['calibrate']} | {f['test_background']} | "
                     f"{f['attack_capture_attack']} | {f['attack_capture_benign']} |")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


# MAIN ------

def pooled_recall(result):
    """Recall over all observable attack processes, weighting each capture by its count."""
    out = {}
    for key in ("medium_plus", "high_plus"):
        num = sum(a[key] * a["observable"] for a in result["attacks"].values() if a[key] is not None)
        den = sum(a["observable"] for a in result["attacks"].values())
        out[key] = num / den if den else None
    return out


def main():
    """Run every variant and write JSON and Markdown results."""
    dcfg = config.load()
    ecfg = load_config()["experiments"]["v2_evidence_1x"]
    cap, tiers = dcfg["composite_cap"], dcfg["tiers"]
    ev = load_events()
    procs = ev[ev["event_id"] == 1]
    spans = {h: (g["timestamp"].max() - g["timestamp"].min()).total_seconds() / 86400
             for h, g in ev[ev["part"] == "test_background"].groupby("host")}
    ptab = process_table(ev)
    print(f"{len(ev)} events, {len(procs)} process creations, {len(ptab)} evaluated processes", flush=True)

    l1, fires, sigma_summary = run_sigma(ev, procs, dcfg["layer1_sigma"])
    print(f"Layer 1: {sigma_summary}", flush=True)
    runs = {name: [] for name in VARIANTS}
    for name, s in run_allowlists(ev, procs, cap).items():
        runs[name].append(evaluate(ev, s, ptab, spans, tiers, ecfg["days_per_week"]))
    thresholds = []
    seeds = dcfg["layer2_windows"]["seeds"]
    for seed in seeds:
        l2, thr = run_layer2(ev, procs, dcfg["layer2_windows"], seed)
        thresholds.append(thr)
        for name, s in composite(ev, l1, l2, cap).items():
            if name in SEEDED or seed == seeds[0]:
                runs[name].append(evaluate(ev, s, ptab, spans, tiers, ecfg["days_per_week"]))
        print(f"seed {seed}: threshold {thr:.6g}", flush=True)

    variants = {}
    for name, rs in runs.items():
        for r in rs:
            r["pooled"] = pooled_recall(r)
        variants[name] = mean_std(rs) if name in SEEDED else rs[0]
    report = {
        "seeds": seeds,
        "layer2_thresholds": thresholds,
        "spans_days": spans,
        "captures": [c for c in atlasv2.capture_ids() if not c.endswith("-benign")],
        "process_counts": {f"{p}/{lab}": int(n) for (p, lab), n in ptab.groupby(["part", "label"]).size().items()},
        "sigma": {"commit": dcfg["layer1_sigma"]["rules"]["commit"], "summary": sigma_summary,
                  "fired": fires, "top_benign": fires[:ecfg["top_benign_rules"]]},
        "variants": variants,
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
