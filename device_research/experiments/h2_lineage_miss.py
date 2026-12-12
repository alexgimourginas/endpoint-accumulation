"""Why lineage accumulation misses the ATLASv2 h2 attacks: chain, evidence per process and distance to threshold.

For every attack capture (h2 in detail, h1 for contrast), per seed: the labeled attack processes with their
lineage parent, the calibrated points of each evidence source, the fused evidence, the lineage score in the
capture, and the lineage thresholds at each budget. Reported as means over seeds.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

import numpy as np

from device_research import evidence as ev
from device_research import evidence_cache
from device_research import lineage as rl
from device_research.experiments.v2_evidence_1x import load_events
from device_research.settings import REPO_ROOT, load_config
from score.device import config
from score.device.features import basename


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "h2_lineage_miss.json"
MD_FILE = RESULTS_DIR / "h2_lineage_miss.md"


# ANALYSIS ------

def main():
    """Collect per-process evidence and lineage peaks per capture, averaged over seeds."""
    dcfg = config.load()
    ccfg = dcfg["calibrated"]
    rcfg = load_config()
    days = rcfg["atlasv2"]["lodo_days"]
    fusion = rcfg["experiments"]["score_sensitivity"]["fusion"]
    budgets = ccfg["budgets_per_host_week"]
    events = ev.add_lodo_columns(load_events(), days)
    procs = events[events["event_id"] == 1].sort_values(["stream", "t", "record_id"], kind="stable")
    parent, raw_parent, method = rl.lineage_parents(events, procs, dcfg["lineage"]["roots"])
    oof = np.isin(procs["day"].to_numpy(), days)
    oof_hw = ev.host_weeks(procs, oof, 7)
    cap_mask = (procs["part"] == "attack").to_numpy()
    raw_fixed, _ = evidence_cache.seedless(procs, days, dcfg, 7)

    per_seed = []
    for seed in dcfg["layer2_windows"]["seeds"]:
        raw = dict(raw_fixed, autoencoder=evidence_cache.autoencoder(procs, days, dcfg, seed))
        pts = ev.lodo_points(raw, procs, days, ccfg)
        full = ev.fuse_points(pts, fusion, ccfg["fusion"]["cap"])
        params = ev.fit_params(procs, full, oof, ccfg["accumulators"], ccfg["fusion"]["cap"])
        oof_lin = ev.accumulate(procs, full, oof, ["lineage"], params, parent)["lineage"]
        thr = {b: v[0] for b, v in ev.budget_thresholds(procs, oof_lin, oof, budgets, oof_hw,
                                                        ccfg["alert_cooldown_s"]).items()}
        lin = ev.accumulate(procs, full, cap_mask, ["lineage", "none"], params, parent)
        per_seed.append({"pts": pts, "full": full, "lineage": lin["lineage"], "thr": thr})

    label = procs["label"].to_numpy()
    capture = procs["capture_id"].to_numpy()
    t = procs["t"].to_numpy()
    images = procs["image"].map(lambda i: basename(i).lower() if isinstance(i, str) else "").to_numpy()
    mean = lambda key, i: float(np.mean([s[key][i] for s in per_seed]))  # noqa: E731
    thr = {b: float(np.mean([s["thr"][b] for s in per_seed])) for b in budgets}
    attacks = {}
    for cap in sorted(set(capture[label == "attack"])):
        idx = np.flatnonzero((capture == cap) & (label == "attack"))
        idx = idx[np.argsort(t[idx], kind="stable")]
        rows = []
        for i in idx:
            p = parent[i]
            rows.append({
                "image": images[i], "t_from_first_s": float(t[i] - t[idx[0]]),
                "parent": images[p] if p >= 0 else None,
                "parent_is_attack": bool(p >= 0 and label[p] == "attack"),
                "raw_parent": images[raw_parent[i]] if raw_parent[i] >= 0 else None,
                "link": method[i],
                "points": {src: float(np.mean([s["pts"][src][i] for s in per_seed])) for src in ev.SOURCES},
                "fused": mean("full", i), "lineage": mean("lineage", i),
            })
        peak = max(r["lineage"] for r in rows)
        attacks[cap] = {"processes": rows, "peak_lineage": peak,
                        "peak_over_threshold": {b: peak / thr[b] for b in budgets}}
    report = {"thresholds": thr, "attacks": attacks}
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    write_markdown(report, budgets)
    print(MD_FILE.read_text(encoding="utf-8"))


# REPORT ------

def write_markdown(r, budgets):
    """Write the peak table and the h2 chains."""
    thr = r["thresholds"]
    lines = [
        "# Why lineage accumulation misses the ATLASv2 h2 attacks", "",
        "Means over 5 seeds, additive fusion, evidence and thresholds exactly as in lineage_sensitivity. Lineage "
        "scores are computed in the attack capture (1x). Thresholds: "
        + ", ".join(f"budget {b}: {thr[b]:.1f}" for b in budgets) + ".", "",
        "| Attack | Peak lineage | " + " | ".join(f"Peak / threshold B{b}" for b in budgets) + " |",
        "|---|---|" + "---|" * len(budgets)]
    for cap, a in r["attacks"].items():
        lines.append(f"| {cap} | {a['peak_lineage']:.1f} | "
                     + " | ".join(f"{a['peak_over_threshold'][b]:.2f}" for b in budgets) + " |")
    for cap, a in r["attacks"].items():
        if not cap.startswith("h2"):
            continue
        lines += ["", f"## {cap}", "",
                  "| +s | Process | Lineage parent | Resolved parent (before root cut) | Link | Sigma | Novelty | "
                  "Autoencoder | Fused | Lineage |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for p in a["processes"]:
            par = (p["parent"] or "-") + (" (attack)" if p["parent_is_attack"] else "")
            lines.append(f"| {p['t_from_first_s']:.0f} | {p['image']} | {par} | {p['raw_parent'] or '-'} | "
                         f"{p['link']} | {p['points']['sigma']:.1f} | {p['points']['novelty']:.1f} | "
                         f"{p['points']['autoencoder']:.1f} | {p['fused']:.1f} | {p['lineage']:.1f} |")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
