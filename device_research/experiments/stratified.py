"""Detections split by attack-unit step count, and the evidence source that fired first (post hoc, descriptive).

Not pre-registered: added in research-freeze to explain why lineage helps on ATLASv2 and not on OpTC. Nothing is
tuned or selected here. Steps are formed as in the sensitivity runs (step_merge_s); a unit is single-step when all
its labeled processes fall in one step.

Detections: unmasked, mean over the five seeds, every detector of the hybrid tables, budgets 1, 2 and 5, at 1x
(recorded timing) and at the worst gap (the fixed inter-step gap with the lowest total unmasked detections for that
detector and budget, as hybrid_summary.md picks it; single host). Counts come from the raw per-seed outcomes of
hybrid_eval (DATA_DIR/derived/hybrid_raw_*.json.gz).

Evidence sources (1x only): the 1x run is repeated per seed from the same calibration (hybrid_eval.calibrate), and
its unmasked detections are checked against the raw outcomes. For each detection: the alerting process (the first
attack process at or above the threshold) and whether it had points of its own or only inherited a lineage score;
and the first-firing source, i.e. the source(s) with points on the earliest labeled process of the unit, up to the
alerting one, that had any points. For the hybrid, which side (event-only or lineage) crossed first.

    python -m device_research.experiments.stratified [atlasv2] [optc]
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
import sys

import numpy as np

from device_research import evidence as ev
from device_research import hybrid as hy
from device_research import prior_baselines as pb
from device_research.experiments import fragmentation as fr
from device_research.experiments import hybrid_eval as he
from device_research.experiments import hybrid_summary as hs
from device_research.experiments import score_sensitivity as ss
from device_research.settings import REPO_ROOT
from score.device import config


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
NAMES = hs.ROWS
STRATA = ["single", "multi"]


# HELPERS ------

def source_label(p_row):
    """Return the source(s) with points on one process, joined with '+', or 'none'."""
    names = [s for s, v in zip(ev.SOURCES, p_row) if v > 0]
    return "+".join(names) if names else "none"


def unit_profile(ds, P, urows):
    """Return per unit: labeled processes, processes with points and steps with points (one seed)."""
    t = ds.procs["t"].to_numpy()
    steps = fr.unit_steps(t, np.asarray(urows), ds.sens["step_merge_s"])
    fired = P[:, :].max(axis=1) > 0
    return {"processes": len(urows), "with_points": int(fired[urows].sum()),
            "steps_with_points": int(sum(fired[s].any() for s in steps))}


# ONE SEED ------

def seed_sources(ds, su, dcfg, pts, sig):
    """Return {(name, budget, unit): detection details or None} and the unit profiles, for one seed at 1x."""
    ccfg = dcfg["calibrated"]
    budgets, cooldown = ccfg["budgets_per_host_week"], ccfg["alert_cooldown_s"]
    hshare = dcfg["hybrid"]["event_share"]
    cal = he.calibrate(ds, su, dcfg, pts, sig)
    full, P, params, thr, hthr = cal["full"], cal["P"], cal["params"], cal["thr"], cal["hthr"]
    t = ds.procs["t"].to_numpy()
    out, prof = {}, {}
    for u, urows in ds.units.items():
        rows = ds.x1_rows[u]
        mask = np.zeros(len(ds.procs), bool)
        mask[rows] = True
        is_att = np.isin(rows, urows)
        sc = ev.accumulate(ds.procs, full, mask, he.BASE, params, None)
        for n in he.LINEAGE:
            gmask = mask
            if su["cross_used"][n] and ds.cross_groups is not None:
                gmask = np.isin(ds.cross_groups, np.unique(ds.cross_groups[rows]))
            sc[n] = hy.lineage_scores(su["spec"], full, P, su["parents"][n], hy.groups(ds, gmask, su["cross_used"][n]))
        prof[u] = unit_profile(ds, P, urows)
        for n in NAMES:
            for b in budgets:
                side = None
                if n in he.HYBRID:
                    ln = "lineage" if n == "hybrid" else "lineage_x"
                    te, tl = hthr[(ln, hshare, b)]
                    s, th = hy.hybrid_score(sc["none"][rows], sc[ln][rows], te, tl), 1.0
                else:
                    s, th = sc[n][rows], thr[n][b]
                td, masked = ss.detection([(t[rows], s, is_att)], th, t[urows[0]], cooldown)
                if td is None or masked:
                    out[(n, b, u)] = None
                    continue
                hit = int(np.flatnonzero(is_att & (s >= th))[0])
                arow = int(rows[hit])
                if n in he.HYBRID:
                    side = "event-only" if sc["none"][arow] >= te else "lineage"
                upto = [r for r in urows if t[r] <= t[arow]]
                first = next((r for r in upto if P[r].max() > 0), None)
                out[(n, b, u)] = {"own": bool(P[arow].max() > 0), "first": "none" if first is None
                                  else source_label(P[first]), "side": side}
    return out, prof


# AGGREGATION ------

def counts_from_raw(ds, raw, js, budgets, n_steps):
    """Return unmasked detections per detector, budget and stratum at 1x and at the worst gap (mean over seeds)."""
    def unmasked(c):
        return int(c["detected"] and not c["masked"])
    out = {}
    for n in NAMES:
        for b in budgets:
            _, g = hs.worst_gap(js, n, b, "single")
            for st in STRATA:
                us = [u for u in ds.units if (n_steps[u] == 1) == (st == "single")]
                out[f"{n}/{b}/{st}/x1"] = float(np.mean([sum(unmasked(so["x1"][f"{n}/{b}/none/{u}"]) for u in us)
                                                         for so in raw]))
                out[f"{n}/{b}/{st}/worst"] = float(np.mean([sum(unmasked(so["sens"][f"{n}/{b}/{g}/none/single/{u}"])
                                                                for u in us) for so in raw]))
                out[f"{n}/{b}/{st}/worst_gap"] = g
    return out


def run(name, dcfg):
    """Stratified counts and first-firing sources for one dataset."""
    ds = {"atlasv2": hy.load_atlasv2, "optc": hy.load_optc}[name]()
    su = he.setup(ds, dcfg)
    sig = pb.sigma_inputs(ds, dcfg)
    budgets = dcfg["calibrated"]["budgets_per_host_week"]
    t = ds.procs["t"].to_numpy()
    n_steps = {u: len(fr.unit_steps(t, np.asarray(r), ds.sens["step_merge_s"])) for u, r in ds.units.items()}
    raw = he.load_raw(name)
    js = json.loads((RESULTS_DIR / f"hybrid_{name}.json").read_text(encoding="utf-8"))
    counts = counts_from_raw(ds, raw, js, budgets, n_steps)

    seed_outs, profiles = [], []
    for i, seed in enumerate(dcfg["layer2_windows"]["seeds"]):
        so, prof = seed_sources(ds, su, dcfg, ds.seed_points(seed), sig)
        # the repeated 1x run must reproduce hybrid_eval's unmasked detections
        for (n, b, u), d in so.items():
            c = raw[i]["x1"][f"{n}/{b}/none/{u}"]
            if (d is not None) != bool(c["detected"] and not c["masked"]):
                raise SystemExit(f"{name} seed {seed}: {n}/{b}/{u} differs from hybrid_eval")
        seed_outs.append(so)
        profiles.append(prof)
        print(f"{name} seed {seed} done", flush=True)

    sources, own, sides = {}, {}, {}
    nseed = len(seed_outs)
    for n in NAMES:
        for b in budgets:
            for st in STRATA:
                us = [u for u in ds.units if (n_steps[u] == 1) == (st == "single")]
                dets = [so[(n, b, u)] for so in seed_outs for u in us if so[(n, b, u)] is not None]
                key = f"{n}/{b}/{st}"
                src = {}
                for d in dets:
                    src[d["first"]] = src.get(d["first"], 0) + 1 / nseed
                sources[key] = dict(sorted(src.items()))
                own[key] = sum(d["own"] for d in dets) / nseed
                if n in he.HYBRID:
                    sd = {}
                    for d in dets:
                        sd[d["side"]] = sd.get(d["side"], 0) + 1 / nseed
                    sides[key] = sd
    per_unit = {}
    for u in ds.units:
        per_unit[u] = {"steps": n_steps[u], "processes": profiles[0][u]["processes"],
                       "with_points": float(np.mean([p[u]["with_points"] for p in profiles])),
                       "steps_with_points": float(np.mean([p[u]["steps_with_points"] for p in profiles])),
                       "detected_1x_b2": {n: float(np.mean([so[(n, 2, u)] is not None for so in seed_outs]))
                                          for n in NAMES},
                       "first_b2_none": sorted({so[("none", 2, u)]["first"] for so in seed_outs
                                                if so[("none", 2, u)] is not None})}
    return {"dataset": name, "lineage": su["name"], "budgets": budgets, "detectors": NAMES,
            "n_units": {st: sum((s == 1) == (st == "single") for s in n_steps.values()) for st in STRATA},
            "steps": n_steps, "counts": counts, "first_source": sources, "alert_own_points": own,
            "hybrid_side": sides, "per_unit": per_unit}


# REPORT ------

def write_markdown(results):
    """Write device_research/results/stratified.md."""
    lines = ["# Detections by attack-unit step count (post hoc, descriptive)", "",
             "Not pre-registered; added before the paper to explain the cross-dataset difference. Nothing here is "
             "tuned or selected. A unit is single-step when all its labeled processes fall within one step "
             "(step_merge_s, as in the sensitivity runs). Unmasked detections, mean over 5 seeds. Worst gap: the "
             "fixed inter-step gap with the lowest total for that detector and budget (as in hybrid_summary.md), "
             "single host; single-step units have no inter-step gap to stretch, so their worst-gap count only "
             "moves through the placement into another benign stream.", "",
             "First source: the source(s) with points on the earliest labeled process of the unit (up to the "
             "alerting process) that had any; counted over 1x detections, mean over seeds. Own points: detections "
             "whose alerting process had points of its own (the rest alerted only on a score inherited along the "
             "lineage).", ""]
    for r in results.values():
        nu = r["n_units"]
        lines += [f"## {r['dataset']} (lineage = {r['lineage']}; {nu['single']} single-step, {nu['multi']} "
                  "multi-step units)", "",
                  "Steps per unit: " + ", ".join(f"{u}: {s}" for u, s in r["steps"].items()) + ".", ""]
        for b in r["budgets"]:
            lines += [f"### Budget {b}", "",
                      f"| Detector | 1x single /{nu['single']} | 1x multi /{nu['multi']} | worst gap single | "
                      "worst gap multi | first source (single) | first source (multi) | own points single / multi |",
                      "|---|---|---|---|---|---|---|---|"]
            for n in r["detectors"]:
                c = r["counts"]
                g = c[f"{n}/{b}/single/worst_gap"]

                def src(st):
                    return ", ".join(f"{k} {v:.1f}" for k, v in r["first_source"][f"{n}/{b}/{st}"].items()) or "-"
                lines.append(f"| {hs.LABEL[n]} | {c[f'{n}/{b}/single/x1']:.1f} | {c[f'{n}/{b}/multi/x1']:.1f} | "
                             f"{c[f'{n}/{b}/single/worst']:.1f} ({g}) | {c[f'{n}/{b}/multi/worst']:.1f} ({g}) | "
                             f"{src('single')} | {src('multi')} | {r['alert_own_points'][f'{n}/{b}/single']:.1f} / "
                             f"{r['alert_own_points'][f'{n}/{b}/multi']:.1f} |")
            hy_cells = []
            for n in he.HYBRID:
                for st in STRATA:
                    sd = r["hybrid_side"][f"{n}/{b}/{st}"]
                    hy_cells.append(f"{n} {st}: " + (", ".join(f"{k} {v:.1f}" for k, v in sorted(sd.items())) or "-"))
            lines += ["", "Hybrid side that crossed first (1x): " + "; ".join(hy_cells) + ".", ""]
        lines += ["### Per unit (budget 2, 1x)", "",
                  "| Unit | Steps | Labeled processes | With points | Steps with points | event-only | lineage | "
                  "hybrid | RBA trailing | First source (event-only) |", "|---|---|---|---|---|---|---|---|---|---|"]
        for u, p in r["per_unit"].items():
            d = p["detected_1x_b2"]
            lines.append(f"| {u} | {p['steps']} | {p['processes']} | {p['with_points']:.1f} | "
                         f"{p['steps_with_points']:.1f} | {d['none']:.1f} | {d['lineage']:.1f} | {d['hybrid']:.1f} | "
                         f"{d['rba']:.1f} | {', '.join(p['first_b2_none']) or '-'} |")
        lines.append("")
    (RESULTS_DIR / "stratified.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    """Run the datasets named on the command line (default both) and merge into the results files."""
    dcfg = config.load()
    path = RESULTS_DIR / "stratified.json"
    results = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    for name in sys.argv[1:] or ["atlasv2", "optc"]:
        results[name] = run(name, dcfg)
        path.write_text(json.dumps(results, indent=1), encoding="utf-8")
        write_markdown(results)
        print(f"{name} written", flush=True)
    print((RESULTS_DIR / "stratified.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
