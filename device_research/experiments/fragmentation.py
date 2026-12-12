"""Adversary against lineage: each attack split into k disconnected pieces; and how conspicuous such launches are.

Pre-registered in config/research.yaml (experiments.fragmentation, experiments.launch_conspicuousness).

Fragmentation, score level only (evidence, timing and logs unchanged). A unit's labeled processes form steps as in
the sensitivity runs (step_merge_s). The time-ordered steps are split into k contiguous pieces (numpy
array_split), k = 1 .. the unit's step count; in pieces 2..k every parent link (local and cross-host) to a process
outside the piece is removed, as if each piece were started by an OS root (scheduled task, service, WMI). Units
with fewer steps than k stay at one piece per step. Detection at recorded (1x) timing on the unit's real test
stream, thresholds from the calibration days (unchanged: benign data is not touched), unmasked detections, mean
over the five seeds, every detector of the hybrid tables.

Conspicuousness. Processes whose resolved parent (raw link, before any root cut) is the Task Scheduler host
(taskeng.exe, or svchost.exe whose own command line contains "Schedule"), services.exe or wmiprvse.exe: the share
with points > 0 from each source (autoencoder: mean over seeds), benign vs labeled attack.

    python -m device_research.experiments.fragmentation [atlasv2] [optc]
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
import sys

import numpy as np

from device_research import evidence as ev
from device_research import hybrid as hy
from device_research import prior_baselines as pb
from device_research.experiments import hybrid_eval as he
from device_research.experiments import score_sensitivity as ss
from device_research.settings import REPO_ROOT, load_config
from score.device import config
from score.device.features import basename


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
NAMES = he.BASE + he.LINEAGE + ["hybrid", "hybrid_x"]


# PIECES ------

def unit_steps(t, urows, merge_s):
    """Return the unit's steps (arrays of positions) in time order, as the sensitivity runs form them."""
    urows = urows[np.argsort(t[urows], kind="stable")]
    cuts = np.flatnonzero(np.diff(t[urows]) > merge_s) + 1
    return np.split(urows, cuts)


def piece_of(steps, k):
    """Return {row: piece number} for k contiguous pieces of steps (k above the step count: one per step)."""
    groups = np.array_split(np.arange(len(steps)), min(k, len(steps)))
    return {int(r): pi for pi, g in enumerate(groups) for si in g for r in steps[si]}


def cut_parents(parents, pieces):
    """Return copies of the parent arrays with every link of a piece 2..k process to outside its piece removed."""
    out = []
    for par in parents:
        p = par.copy()
        for r, pi in pieces.items():
            if pi > 0 and p[r] >= 0 and pieces.get(int(p[r])) != pi:
                p[r] = -1
        out.append(p)
    return out


# ONE SEED ------

def seed_fragmentation(ds, su, dcfg, pts, sig, merge_s, kmax):
    """Return {(name, budget, k, unit): unmasked detected} for one seed."""
    ccfg = dcfg["calibrated"]
    budgets, cooldown = ccfg["budgets_per_host_week"], ccfg["alert_cooldown_s"]
    cal = he.calibrate(ds, su, dcfg, pts, sig)
    full, P, params, thr, hthr = cal["full"], cal["P"], cal["params"], cal["thr"], cal["hthr"]
    hshare = dcfg["hybrid"]["event_share"]
    t = ds.procs["t"].to_numpy()
    out = {}
    for u, urows in ds.units.items():
        rows = ds.x1_rows[u]
        mask = np.zeros(len(ds.procs), bool)
        mask[rows] = True
        is_att = np.isin(rows, urows)
        base = ev.accumulate(ds.procs, full, mask, he.BASE, params, None)
        steps = unit_steps(t, np.asarray(urows), merge_s)
        for k in range(1, kmax + 1):
            pieces = piece_of(steps, k)
            lin = {}
            for n in he.LINEAGE:
                parents = cut_parents(su["parents"][n], pieces)
                gmask = mask
                if su["cross_used"][n] and ds.cross_groups is not None:
                    gmask = np.isin(ds.cross_groups, np.unique(ds.cross_groups[rows]))
                lin[n] = hy.lineage_scores(su["spec"], full, P, parents, hy.groups(ds, gmask, su["cross_used"][n]))
            for n in NAMES:
                for b in budgets:
                    if n in ("hybrid", "hybrid_x"):
                        ln = "lineage" if n == "hybrid" else "lineage_x"
                        s, th = hy.hybrid_score(base["none"][rows], lin[ln][rows], *hthr[(ln, hshare, b)]), 1.0
                    else:
                        s, th = (lin[n] if n in he.LINEAGE else base[n])[rows], thr[n][b]
                    td, masked = ss.detection([(t[rows], s, is_att)], th, t[urows[0]], cooldown)
                    out[(n, b, k, u)] = bool(td is not None and not masked)
    return out


# CONSPICUOUSNESS ------

def launch_parents(ds, lcfg):
    """Return {row: parent type} for processes whose raw parent is a scheduled-task, service or WMI host."""
    raw = hy.raw_parents(ds)
    images = [basename(x) for x in ds.procs["image"]]
    cmd = ds.procs["command_line"].fillna("").str.lower().to_numpy()
    out = {}
    for i, p in enumerate(raw):
        if p < 0:
            continue
        name = images[p]
        if name in lcfg["task_scheduler_images"] or (name == "svchost.exe"
                                                     and lcfg["task_scheduler_svchost_marker"] in cmd[p]):
            out[i] = "task scheduler"
        elif name in lcfg["other_parents"]:
            out[i] = name
    return out


def conspicuousness(ds, dcfg, lcfg):
    """Return per parent type and benign/attack: count and share with points > 0 per source."""
    kinds = launch_parents(ds, lcfg)
    lab = ds.procs["label"].to_numpy() == "attack"
    seeds = dcfg["layer2_windows"]["seeds"]
    pts = [ds.seed_points(s) for s in seeds]
    out = {}
    for kind in ["task scheduler"] + lcfg["other_parents"]:
        for side, want in (("benign", False), ("attack", True)):
            rows = np.array([r for r, k in kinds.items() if k == kind and lab[r] == want], dtype=int)
            cell = {"processes": int(len(rows))}
            if len(rows):
                for src in ev.SOURCES:
                    cell[src] = float(np.mean([np.mean(p[src][rows] > 0) for p in pts]))
                cell["any"] = float(np.mean([np.mean(np.max([p[s][rows] for s in ev.SOURCES], axis=0) > 0)
                                             for p in pts]))
            out[f"{kind}/{side}"] = cell
    return out


# MAIN ------

def run(name, dcfg, rcfg):
    """Fragmentation and conspicuousness for one dataset."""
    ds = {"atlasv2": hy.load_atlasv2, "optc": hy.load_optc}[name]()
    su = he.setup(ds, dcfg)
    sig = pb.sigma_inputs(ds, dcfg)
    merge_s = ds.sens["step_merge_s"]
    t = ds.procs["t"].to_numpy()
    n_steps = {u: len(unit_steps(t, np.asarray(r), merge_s)) for u, r in ds.units.items()}
    kmax = max(n_steps.values())
    budgets = rcfg["experiments"]["fragmentation"]["budgets"]
    seed_outs = []
    for seed in dcfg["layer2_windows"]["seeds"]:
        seed_outs.append(seed_fragmentation(ds, su, dcfg, ds.seed_points(seed), sig, merge_s, kmax))
        print(f"{name} seed {seed} done", flush=True)
    det = {f"{n}/{b}/{k}": float(np.mean([sum(so[(n, b, k, u)] for u in ds.units) for so in seed_outs]))
           for n in NAMES for b in budgets for k in range(1, kmax + 1)}
    per_unit = {f"{n}/{b}/{k}/{u}": float(np.mean([so[(n, b, k, u)] for so in seed_outs]))
                for n in NAMES for b in budgets for k in range(1, kmax + 1) for u in ds.units}
    return {"dataset": name, "units": list(ds.units), "steps": n_steps, "kmax": kmax, "budgets": budgets,
            "detectors": NAMES, "lineage": su["name"], "detected": det, "per_unit": per_unit,
            "conspicuousness": conspicuousness(ds, dcfg, rcfg["experiments"]["launch_conspicuousness"])}


def write_markdown(results):
    """Write device_research/results/fragmentation.md."""
    lines = ["# Fragmentation adversary and launch conspicuousness", "",
             "Score-level adversary: each attack's lineage split into k disconnected pieces, pieces 2..k started "
             "under an OS root (all their links to outside the piece removed); evidence and timing unchanged. "
             "Recorded (1x) timing, unmasked detections, mean over 5 seeds; thresholds from the calibration days. "
             "Units with fewer steps than k stay at one piece per step. Pre-registered in config/research.yaml.", ""]
    for r in results.values():
        ks = range(1, r["kmax"] + 1)
        steps = ", ".join(f"{u}: {s}" for u, s in r["steps"].items())
        lines += [f"## {r['dataset']} ({len(r['units'])} units; lineage = {r['lineage']})", "",
                  f"Steps per unit: {steps}.", ""]
        for b in r["budgets"]:
            lines += [f"### Budget {b}", "", "| Detector | " + " | ".join(f"k={k}" for k in ks) + " |",
                      "|---|" + "---|" * len(ks)]
            for n in r["detectors"]:
                lines.append(f"| {n} | " + " | ".join(f"{r['detected'][f'{n}/{b}/{k}']:.1f}" for k in ks) + " |")
            lines.append("")
        lines += ["### Launches by the Task Scheduler host, services.exe and wmiprvse.exe", "",
                  "Share of such processes with points > 0 from each source (autoencoder: mean over seeds).", "",
                  "| Parent | Side | Processes | Sigma | Novelty | Autoencoder | Any |", "|---|---|---|---|---|---|---|"]
        for key, c in r["conspicuousness"].items():
            kind, side = key.split("/")
            if c["processes"]:
                lines.append(f"| {kind} | {side} | {c['processes']} | {c['sigma']:.3f} | {c['novelty']:.3f} | "
                             f"{c['autoencoder']:.3f} | {c['any']:.3f} |")
            else:
                lines.append(f"| {kind} | {side} | 0 | - | - | - | - |")
        lines.append("")
    (RESULTS_DIR / "fragmentation.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    """Run the datasets named on the command line (default both) and merge into the results files."""
    dcfg, rcfg = config.load(), load_config()
    path = RESULTS_DIR / "fragmentation.json"
    results = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    for name in [a for a in sys.argv[1:]] or ["atlasv2", "optc"]:
        results[name] = run(name, dcfg, rcfg)
        path.write_text(json.dumps(results, indent=1), encoding="utf-8")
        write_markdown(results)
        print(f"{name} written", flush=True)
    print((RESULTS_DIR / "fragmentation.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
