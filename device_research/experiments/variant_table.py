"""Every lineage variant (path, top-m, sources x rule and OS roots) on both datasets: does the conclusion depend
on the selection?

For each candidate: thresholds by leave-one-day-out at budgets 1, 2 and 5; unmasked detections at 1x; the worst
unmasked detections over the fixed inter-step gaps (single host); false alerts per host-week. Five seeds from the
evidence cache, all sources, no cross-host links. Same evaluation as hybrid_eval for its lineage row.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

import numpy as np

from device_research import evidence as ev
from device_research import hybrid as hy
from device_research import placement as pl
from device_research.experiments import score_sensitivity as ss
from device_research.settings import REPO_ROOT
from score.device import alerts, config, lineage


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "variant_table.json"
MD_FILE = RESULTS_DIR / "variant_table.md"
NO_REPEAT_S = 1e12


# ONE CANDIDATE ------

def evaluate(ds, spec, par, full, P, budgets, cooldown):
    """Return {budget: (1x unmasked, {gap: unmasked}, FA per host-week)} for one candidate and seed."""
    procs = ds.procs
    t = procs["t"].to_numpy()
    lab = procs["label"].to_numpy() == "attack"
    oof = np.isin(procs["day"].to_numpy(), ds.days)
    oof_hw = ev.host_weeks(procs, oof, 7)
    s_oof = hy.lineage_scores(spec, full, P, [par], hy.groups(ds, oof, cross=False))
    thr = {b: v[0] for b, v in ev.budget_thresholds(procs, s_oof, oof, budgets, oof_hw, cooldown).items()}
    fa_mask = np.zeros(len(procs), bool)
    for rows in ds.fa_rows.values():
        fa_mask[rows] = True
    benign = hy.lineage_scores(spec, full, P, [par], hy.groups(ds, fa_mask, cross=False))
    test_mask = fa_mask.copy()
    for rows in ds.x1_rows.values():
        test_mask[rows] = True
    test = hy.lineage_scores(spec, full, P, [par], hy.groups(ds, test_mask, cross=False))
    out = {}
    for b in budgets:
        fa_n, fa_d = 0, 0.0
        for rows in ds.fa_rows.values():
            fa_n += len(alerts.state_episode_starts(t[rows], benign[rows], thr[b], cooldown))
            fa_d += (t[rows].max() - t[rows].min()) / 86400
        x1 = 0
        gaps = {str(g): 0 for g in ds.sens["gaps_s"] if g != "original"}
        for u, urows in ds.units.items():
            rows = ds.x1_rows[u]
            td, masked = ss.detection([(t[rows], test[rows], np.isin(rows, urows))], thr[b], t[urows[0]], cooldown)
            x1 += int(td is not None and not masked)
            # attack lineage from its own links only (placement does not change it)
            pos = {r: i for i, r in enumerate(urows)}
            lp = np.array([pos.get(par[r], -1) if par[r] >= 0 and lab[par[r]] else -1 for r in urows])
            att = lineage.variant_scores(spec[0], full[urows], P[urows], [lp], spec[1])
            cuts = np.flatnonzero(np.diff(t[urows]) > ds.sens["step_merge_s"]) + 1
            steps = np.split(np.arange(len(urows)), cuts)
            step_t = [t[urows][s] for s in steps]
            anchor = pl.anchor_time(step_t[0][0], ds.sens["anchor_date"])
            bg = ds.fa_rows[ds.homes[u]]
            for g in gaps:
                placed = pl.place_steps(step_t, anchor, float(g))
                keep = list(range(len(steps)))
                period = ds.sens["tile_period_s"]
                if period is None:
                    keep = [i for i in keep if placed[i][-1] <= t[bg].max()]
                    period = NO_REPEAT_S
                if not keep:
                    continue
                sel = np.concatenate([steps[i] for i in keep])
                at = np.concatenate([placed[i] for i in keep])
                tb, sb = pl.tiled(t[bg], benign[bg], at.max(), period)
                tt = np.concatenate([tb, at])
                sc = np.concatenate([sb, att[sel]])
                ia = np.concatenate([np.zeros(len(tb), bool), np.ones(len(at), bool)])
                o = np.argsort(tt, kind="stable")
                td, masked = ss.detection([(tt[o], sc[o], ia[o])], thr[b], placed[0][0], cooldown)
                gaps[g] += int(td is not None and not masked)
        out[b] = (x1, gaps, fa_n / fa_d * 7)
    return out


# REFERENCE ROWS ------

REF = ["none", "fixed_3600s", "cusum", "rba", "rba_centered", "nodlink", "hybrid"]
REF_LABEL = {"none": "event-only", "fixed_3600s": "fixed 1 h", "cusum": "CUSUM", "rba": "RBA trailing",
             "rba_centered": "RBA centred (+30 min)", "nodlink": "NODLINK-style", "hybrid": "hybrid (selected)"}


def reference_rows(ds, budgets):
    """Return the non-lineage detectors with the same definitions, from hybrid_eval's per-seed outcomes."""
    from device_research.experiments import hybrid_eval as he
    raw = he.load_raw(ds.name)
    t = ds.procs["t"].to_numpy()
    span = sum((t[rows].max() - t[rows].min()) / 86400 for rows in ds.fa_rows.values())
    gaps = [str(g) for g in ds.sens["gaps_s"] if g != "original"]
    out = {}
    for n in REF:
        out[n] = {}
        for b in budgets:
            def unmasked(c):
                return int(c["detected"] and not c["masked"])
            x1 = np.mean([sum(unmasked(so["x1"][f"{n}/{b}/none/{u}"]) for u in ds.units) for so in raw])
            g = {gp: float(np.mean([sum(unmasked(so["sens"][f"{n}/{b}/{gp}/none/single/{u}"]) for u in ds.units)
                                    for so in raw])) for gp in gaps}
            fa = np.mean([sum(len(so["fa_starts"][f"{n}/{b}/{h}"]) for h in ds.fa_rows) / span * 7 for so in raw])
            out[n][str(b)] = {"x1": float(x1), "gaps": g, "worst_gap": min(g.values()), "fa": float(fa)}
    return out


# MAIN ------

def main():
    """Evaluate every candidate on both datasets and write the table."""
    dcfg = config.load()
    lcfg, ccfg = dcfg["lineage"], dcfg["calibrated"]
    budgets, cooldown = ccfg["budgets_per_host_week"], ccfg["alert_cooldown_s"]
    sel = json.loads((RESULTS_DIR / "lineage_selection.json").read_text(encoding="utf-8"))
    report = {}
    for loader in (hy.load_atlasv2, hy.load_optc):
        ds = loader()
        raw = hy.raw_parents(ds)
        roots = {"rule": ds.rule_roots, "os": lcfg["os_roots"]}
        parents = {r: hy.local_parents(ds, raw, roots[r]) for r in lcfg["root_sets"]}
        acc = {}
        for seed in dcfg["layer2_windows"]["seeds"]:
            pts = ds.seed_points(seed)
            full = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"])
            P = np.column_stack([pts[s] for s in ev.SOURCES])
            for r in lcfg["root_sets"]:
                for spec in hy.specs(lcfg):
                    res = evaluate(ds, spec, parents[r], full, P, budgets, cooldown)
                    acc.setdefault(hy.spec_name(spec, r), []).append(res)
            print(f"{ds.name} seed {seed} done", flush=True)
        rows = {}
        for name, runs in acc.items():
            rows[name] = {str(b): {"x1": float(np.mean([x[b][0] for x in runs])),
                                   "gaps": {g: float(np.mean([x[b][1][g] for x in runs])) for g in runs[0][b][1]},
                                   "fa": float(np.mean([x[b][2] for x in runs]))} for b in budgets}
            for b in budgets:
                g = rows[name][str(b)]["gaps"]
                rows[name][str(b)]["worst_gap"] = min(g.values())
        report[ds.name] = {"units": len(ds.units), "selected": sel["datasets"][ds.name]["selected"]["name"],
                           "rows": rows, "reference": reference_rows(ds, budgets)}
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    lines = ["# Every lineage variant on both datasets", "",
             "Unmasked detections (mean over 5 seeds) at 1x and at the worst fixed inter-step gap (single host), and "
             "false alerts per host-week (mean over hosts' total). Thresholds by leave-one-day-out per variant. The "
             "selected variant per dataset is marked; the selection used calibration days only. Reference rows: the "
             "other detectors with the same definitions, from hybrid_eval's per-seed outcomes.", ""]
    for ds_name, d in report.items():
        lines += [f"## {ds_name} (of {d['units']} units)", "",
                  "| Variant | " + " | ".join(f"1x B{b} | worst B{b} | FA B{b}" for b in budgets) + " |",
                  "|---|" + "---|---|---|" * len(budgets)]
        for name, row in d["rows"].items():
            mark = " (selected)" if name == d["selected"] else ""
            cells = [f"{row[str(b)]['x1']:.1f} | {row[str(b)]['worst_gap']:.1f} | {row[str(b)]['fa']:.1f}" for b in budgets]
            lines.append(f"| {name}{mark} | " + " | ".join(cells) + " |")
        for name, row in d["reference"].items():
            cells = [f"{row[str(b)]['x1']:.1f} | {row[str(b)]['worst_gap']:.1f} | {row[str(b)]['fa']:.1f}" for b in budgets]
            lines.append(f"| reference: {REF_LABEL[name]} | " + " | ".join(cells) + " |")
        lines.append("")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
