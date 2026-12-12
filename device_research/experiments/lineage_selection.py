"""Chooses the lineage variant, m and root set per dataset on the calibration days only.

Rule from config/device.yaml lineage.selection, fixed before any test result: a candidate is feasible if its
leave-one-day-out threshold transfer keeps held-out false alerts within the budget (up to max_transfer_excess
episodes over all folds); among feasible candidates, the lowest mean probe-chain length wins; ties go to the
simpler variant and the OS roots. No attack or test-day data is read here.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

import numpy as np

from device_research import evidence as ev
from device_research import hybrid as hy
from device_research.settings import REPO_ROOT
from score.device import config, fusion, lineage


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "lineage_selection.json"
MD_FILE = RESULTS_DIR / "lineage_selection.md"


# PROBES ------

def probe_length(spec, thr, scfg, ccfg):
    """Return the mean over probe chains of the processes needed before the chain crosses thr."""
    caps = {s: ccfg["sources"][s]["cap"] for s in ev.SOURCES}
    n = scfg["max_chain"]
    lengths = []
    for chain in scfg["probe_chains"]:
        pts = np.array([[scfg["probes"][chain[i % len(chain)]][s] * caps[s] for s in ev.SOURCES] for i in range(n)])
        e = fusion.fuse(pts, "additive", ccfg["fusion"]["cap"])
        scores = lineage.variant_scores(spec[0], e, pts, [np.arange(n) - 1], spec[1])
        hit = np.flatnonzero(scores >= thr)
        lengths.append(hit[0] + 1 if len(hit) else n + 1)
    return float(np.mean(lengths))


# SELECTION ------

def evaluate(ds, dcfg):
    """Return per-candidate transfer excess, probe length and thresholds, averaged over seeds."""
    lcfg, ccfg = dcfg["lineage"], dcfg["calibrated"]
    scfg = lcfg["selection"]
    budget, cooldown = scfg["budget"], ccfg["alert_cooldown_s"]
    raw = hy.raw_parents(ds)
    roots = {"rule": ds.rule_roots, "os": lcfg["os_roots"]}
    parents = {r: hy.local_parents(ds, raw, roots[r]) for r in lcfg["root_sets"]}
    oof = np.isin(ds.procs["day"].to_numpy(), ds.days)
    oof_hw = ev.host_weeks(ds.procs, oof, 7)
    groups = hy.groups(ds, oof, cross=False)
    rows = {}
    for seed in dcfg["layer2_windows"]["seeds"]:
        pts = ds.seed_points(seed)
        full = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"])
        P = np.column_stack([pts[s] for s in ev.SOURCES])
        for r in lcfg["root_sets"]:
            for spec in hy.specs(lcfg):
                s = hy.lineage_scores(spec, full, P, [parents[r]], groups)
                thr = {b: v[0] for b, v in ev.budget_thresholds(ds.procs, s, oof, ccfg["budgets_per_host_week"],
                                                                oof_hw, cooldown).items()}
                acc = rows.setdefault((r, spec), {"excess": [], "probe": [], "thr": []})
                acc["excess"].append(hy.transfer_excess(ds, s, budget, cooldown))
                acc["probe"].append(probe_length(spec, thr[budget], scfg, ccfg))
                acc["thr"].append(thr)
        print(f"{ds.name} seed {seed} done", flush=True)
    out = []
    for (r, spec), acc in rows.items():
        out.append({"roots": r, "variant": spec[0], "m": spec[1], "name": hy.spec_name(spec, r),
                    "transfer_excess": float(np.mean(acc["excess"])), "probe_length": float(np.mean(acc["probe"])),
                    "thresholds": {str(b): float(np.mean([t[b] for t in acc["thr"]]))
                                   for b in ccfg["budgets_per_host_week"]},
                    "feasible": bool(np.mean(acc["excess"]) <= scfg["max_transfer_excess"])})
    return out


def choose(candidates, scfg):
    """Return the selected candidate under the configured rule."""
    pool = [c for c in candidates if c["feasible"]] or candidates
    vorder = {v: i for i, v in enumerate(scfg["tie_break_variants"])}
    rorder = {r: i for i, r in enumerate(scfg["tie_break_roots"])}
    return min(pool, key=lambda c: (round(c["probe_length"], 6), vorder[c["variant"]], c["m"] or 0,
                                    rorder[c["roots"]]))


# MAIN ------

def main():
    """Run the selection on both datasets and write JSON and Markdown."""
    dcfg = config.load()
    scfg = dcfg["lineage"]["selection"]
    report = {"rule": scfg, "datasets": {}}
    for loader in (hy.load_atlasv2, hy.load_optc):
        ds = loader()
        cands = evaluate(ds, dcfg)
        report["datasets"][ds.name] = {"candidates": cands, "selected": choose(cands, scfg),
                                       "any_feasible": any(c["feasible"] for c in cands)}
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


def write_markdown(r):
    """Write every candidate and the selection per dataset."""
    s = r["rule"]
    lines = ["# Lineage variant selection on calibration days", "",
             f"Rule (config/device.yaml lineage.selection, fixed before testing): budget {s['budget']}/host-week; "
             f"feasible if leave-one-day-out held-out false alerts exceed the budget by at most "
             f"{s['max_transfer_excess']} episodes over all folds; then lowest mean probe-chain length; ties to the "
             f"simpler variant ({' < '.join(s['tie_break_variants'])}, smaller m) and roots "
             f"({' < '.join(s['tie_break_roots'])}). Probe chains: {s['probe_chains']} with points "
             f"{s['probes']} (fractions of each source's cap). Means over 5 seeds. No attack data is used.", ""]
    for name, d in r["datasets"].items():
        sel = d["selected"]
        lines += [f"## {name}", "", f"Selected: **{sel['name']}**" + ("" if d["any_feasible"] else
                  " (no candidate met the transfer rule; chosen from all)") + ".", "",
                  "| Candidate | Transfer excess (episodes) | Feasible | Probe length | Thr B1 | Thr B2 | Thr B5 |",
                  "|---|---|---|---|---|---|---|"]
        for c in sorted(d["candidates"], key=lambda c: (not c["feasible"], c["probe_length"])):
            t = c["thresholds"]
            lines.append(f"| {c['name']} | {c['transfer_excess']:.2f} | {'yes' if c['feasible'] else 'no'} | "
                         f"{c['probe_length']:.2f} | {t['1']:.1f} | {t['2']:.1f} | {t['5']:.1f} |")
        lines.append("")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
