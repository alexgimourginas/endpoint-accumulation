"""What the detectors miss and by how much: the selected lineage on ATLASv2 h2, and every OpTC unit the hybrid misses.

Selected variants from lineage_selection.json (ATLASv2 path/os, OpTC path/rule on the 15-host set), 1x, means over
the 5 seeds. Thresholds come from hybrid_eval.calibrate and test scores from hybrid_eval.scores_on, so every number
is the one behind hybrid_atlasv2.json / hybrid_optc.json: the lineage and event-only budget thresholds, and the
hybrid's two thresholds (event share 0.5 of the allowed calibration episodes). The hybrid alerts when either
score over its own hybrid threshold reaches 1, so for each missed unit the peak ratio of each side shows how far
off it was. OpTC units: those the hybrid misses at budget 2 in hybrid_optc.json (the same 8 at every budget).
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

import numpy as np

from device_research import evidence as ev
from device_research import hybrid as hy
from device_research import prior_baselines as pb
from device_research.experiments import hybrid_eval as he
from device_research.settings import REPO_ROOT
from score.device import config
from score.device.features import basename


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "failure_analysis.json"
MD_FILE = RESULTS_DIR / "failure_analysis.md"
# for contrast, one detected unit per dataset
CONTRAST = {"atlasv2": "h1-m1", "optc": "sc1@sysclient0402"}


def name(p):
    """Return a lowercase executable name."""
    return basename(p).lower() if isinstance(p, str) else ""


def missed_units(ds):
    """Return the units analysed: ATLASv2 h2 (missed by the selected lineage), OpTC units the hybrid misses at B2."""
    if ds.name == "atlasv2":
        return [u for u in ds.units if u.startswith("h2-")]
    r = json.loads((RESULTS_DIR / "hybrid_optc.json").read_text(encoding="utf-8"))
    return [u for u, v in r["x1"]["hybrid/2/none"]["per_unit"].items() if v == 0.0]


# ANALYSIS ------

def analyse(ds, dcfg):
    """Return per-unit chains with points, event-only and lineage scores, and thresholds, averaged over seeds."""
    ccfg = dcfg["calibrated"]
    hshare = dcfg["hybrid"]["event_share"]
    su = he.setup(ds, dcfg)
    sig = pb.sigma_inputs(ds, dcfg)
    raw = hy.raw_parents(ds)
    par = su["parents"]["lineage"][0]
    procs = ds.procs
    lab = procs["label"].to_numpy() == "attack"
    imgs = procs["image"].map(name).to_numpy()
    test_mask = np.zeros(len(procs), bool)
    for rows in list(ds.x1_rows.values()) + list(ds.fa_rows.values()):
        test_mask[rows] = True
    budgets = ccfg["budgets_per_host_week"]
    units = missed_units(ds) + [CONTRAST[ds.name]]
    seeds = []
    for seed in dcfg["layer2_windows"]["seeds"]:
        cal = he.calibrate(ds, su, dcfg, ds.seed_points(seed), sig)
        test = he.scores_on(ds, su, test_mask, cal["full"], cal["P"], cal["params"])
        seeds.append({"P": cal["P"], "full": cal["full"], "lin": test["lineage"], "evt": test["none"],
                      "thr_l": cal["thr"]["lineage"], "thr_e": cal["thr"]["none"],
                      "hthr": {b: cal["hthr"][("lineage", hshare, b)] for b in budgets}})
        print(f"{ds.name} seed {seed} done", flush=True)

    def mean(f):
        return float(np.mean([f(x) for x in seeds]))
    thr = {b: mean(lambda x: x["thr_l"][b]) for b in budgets}
    thr_e = {b: mean(lambda x: x["thr_e"][b]) for b in budgets}
    hthr = {b: [mean(lambda x: x["hthr"][b][0]), mean(lambda x: x["hthr"][b][1])] for b in budgets}
    out = {"variant": su["name"], "thresholds": thr, "event_thresholds": thr_e, "hybrid_thresholds": hthr,
           "units": {}}
    for u in units:
        urows = ds.units[u]
        rows = []
        for i in urows:
            p = par[i]
            pp = raw[i]
            rows.append({"image": imgs[i], "parent": imgs[p] if p >= 0 else None,
                         "parent_attack": bool(p >= 0 and lab[p]),
                         "resolved_parent": imgs[pp] if pp >= 0 else None,
                         "cut_by_root": bool(pp >= 0 and p < 0),
                         "points": {s: mean(lambda x, k=k: x["P"][i, k]) for k, s in enumerate(ev.SOURCES)},
                         "fused": mean(lambda x: x["full"][i]),
                         "lineage": mean(lambda x: x["lin"][i])})
        peak = max(r["lineage"] for r in rows)
        peak_e = max(r["fused"] for r in rows)
        # the hybrid's two ratios per seed: the unit's peak score over that side's hybrid threshold (alert at 1)
        ratio_e = {b: mean(lambda x: x["evt"][urows].max() / x["hthr"][b][0]) for b in budgets}
        ratio_l = {b: mean(lambda x: x["lin"][urows].max() / x["hthr"][b][1]) for b in budgets}
        out["units"][u] = {"processes": rows, "peak": peak, "peak_event": peak_e,
                           "peak_over_threshold": {b: peak / thr[b] for b in budgets},
                           "missing_to_threshold": {b: thr[b] - peak for b in budgets},
                           "event_missing_to_threshold": {b: thr_e[b] - peak_e for b in budgets},
                           "hybrid_event_ratio": ratio_e, "hybrid_lineage_ratio": ratio_l,
                           "with_points": mean(lambda x: int((x["P"][urows].max(axis=1) > 0).sum())),
                           "linked_to_attack_parent": sum(r["parent_attack"] for r in rows),
                           "cut_by_root": sum(r["cut_by_root"] for r in rows)}
    return out


# MAIN ------

def main():
    """Analyse both datasets and write JSON and Markdown."""
    dcfg = config.load()
    report = {ds.name: analyse(ds, dcfg) for ds in (hy.load_atlasv2(), hy.load_optc())}
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    lines = ["# Failure analysis: what the detectors miss and by how much", "",
             "1x, means over 5 seeds, thresholds and scores exactly as in hybrid_eval. ATLASv2: the h2 units the "
             "selected lineage misses. OpTC (15 units): the 8 units the hybrid misses (the same 8 at every budget). "
             "`missing` = threshold minus the unit's peak score (positive = missed): lineage against the lineage "
             "budget threshold, event-only (the fused points of one process) against the event-only threshold. "
             "Hybrid ratios: the unit's peak score over that side's hybrid threshold; the hybrid alerts at 1. "
             "With points: labeled processes with points > 0 from any source. Parent: the lineage parent after the "
             "roots; `cut` = a resolved parent removed because it (or the process) is a root. The last unit per "
             "dataset is a detected one, for contrast.", ""]
    for ds_name, d in report.items():
        thr, the, hth = d["thresholds"], d["event_thresholds"], d["hybrid_thresholds"]
        lines += [f"## {ds_name}: {d['variant']}", "",
                  "Lineage thresholds: " + ", ".join(f"B{b} {v:.1f}" for b, v in thr.items())
                  + ". Event-only thresholds: " + ", ".join(f"B{b} {v:.1f}" for b, v in the.items())
                  + ". Hybrid thresholds (event-only / lineage): "
                  + ", ".join(f"B{b} {v[0]:.1f} / {v[1]:.1f}" for b, v in hth.items()) + ".", "",
                  "| Unit | Processes | With points | Linked to attack parent | Cut by root | Peak lineage | "
                  "Peak event-only | " + " | ".join(f"Missing lineage B{b}" for b in thr) + " | "
                  + " | ".join(f"Missing event-only B{b}" for b in thr) + " | Hybrid ratios B2 (event / lineage) |",
                  "|---|---|---|---|---|---|---|" + "---|" * (2 * len(thr) + 1)]
        for u, x in d["units"].items():
            lines.append(f"| {u} | {len(x['processes'])} | {x['with_points']:.1f} | {x['linked_to_attack_parent']} | "
                         f"{x['cut_by_root']} | {x['peak']:.1f} | {x['peak_event']:.1f} | "
                         + " | ".join(f"{v:.1f}" for v in x["missing_to_threshold"].values()) + " | "
                         + " | ".join(f"{v:.1f}" for v in x["event_missing_to_threshold"].values()) + " | "
                         + f"{x['hybrid_event_ratio'][2]:.2f} / {x['hybrid_lineage_ratio'][2]:.2f} |")
        for u, x in d["units"].items():
            lines += ["", f"### {u}", "", "| Process | Parent (after roots) | Resolved parent | Sigma | Novelty | "
                      "Autoencoder | Fused | Lineage |", "|---|---|---|---|---|---|---|---|"]
            top = sorted(x["processes"], key=lambda r: -r["lineage"])[:12]
            for r in top:
                par = (r["parent"] or "-") + (" (attack)" if r["parent_attack"] else "")
                lines.append(f"| {r['image']} | {par} | {r['resolved_parent'] or '-'}{' (cut)' if r['cut_by_root'] else ''}"
                             f" | {r['points']['sigma']:.1f} | {r['points']['novelty']:.1f} | "
                             f"{r['points']['autoencoder']:.1f} | {r['fused']:.1f} | {r['lineage']:.1f} |")
            if len(x["processes"]) > 12:
                lines.append(f"| ({len(x['processes']) - 12} more with lower lineage scores) | | | | | | | |")
        lines.append("")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
