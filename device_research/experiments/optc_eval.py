"""Accumulators on OpTC: 1x on the real test days, and score-level sensitivity with real benign background.

Units are (scenario, host) pairs with observable labeled processes. Evidence: Sigma, novelty and an autoencoder
on command-line tokens plus per-process action counts (file, flow, registry, module, ...), all leave-one-day-out
over the train days, five seeds, from the evidence cache.

1x: every accumulator runs over each host's test stream as recorded (attacks in place). Detection: a labeled
process of the unit at or above threshold; TTD from the unit's first labeled malicious process (ground-truth
start). False alerts: state episodes on the same stream with the labeled processes removed. Masked: the episode
open at detection started before the unit's first observable labeled process.

Sensitivity: the unit's labeled processes, grouped into steps, are placed into the host's test stream without
them, from the first test day at the attack's original time of day, with fixed gaps. The benign stream is never
repeated: steps that would fall after its end are dropped and counted.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

import numpy as np
import pandas as pd

from device_research import evidence as ev
from device_research import evidence_cache
from device_research import lineage as rl
from device_research import placement as pl
from device_research.experiments import score_sensitivity as ss
from device_research.loaders import optc_ecar
from device_research.settings import REPO_ROOT, load_config
from score.device import alerts, baselines, config, features


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
X1_JSON, X1_MD = RESULTS_DIR / "optc_1x.json", RESULTS_DIR / "optc_1x.md"
SENS_JSON, SENS_MD = RESULTS_DIR / "optc_sensitivity.json", RESULTS_DIR / "optc_sensitivity.md"
LINEAGE = ["lineage", "lineage_tree"]
# Tiling period far beyond any stream, so placement never repeats the benign stream
NO_REPEAT_S = 1e12


# DATA ------

def frame():
    """Return (events, process creations) with leave-one-day-out columns."""
    days = optc_ecar.cfg()["lodo_days"]
    events = ev.add_lodo_columns(optc_ecar.load_events(), days)
    procs = events[events["event_id"] == 1].sort_values(["stream", "t", "record_id"], kind="stable")
    return events, procs


def units(procs):
    """Return {unit: positions of its labeled processes, time-ordered}; unit = scenario@host."""
    lab = procs["label"].to_numpy() == "attack"
    t = procs["t"].to_numpy()
    out = {}
    for (sc, host), idx in procs[lab].groupby(["attack_name", "host"]).indices.items():
        pos = np.flatnonzero(lab)[idx]
        out[f"{sc}@{host}"] = pos[np.argsort(t[pos], kind="stable")]
    return dict(sorted(out.items()))


def first_actions(unit_names):
    """Return {unit: earliest ground-truth start of a labeled process on that host for that scenario}."""
    gt = optc_ecar.ground_truth()
    out = {}
    for u in unit_names:
        sc, host = u.split("@")
        out[u] = float(gt[(gt["scenario"] == sc) & (gt["host"] == host)]["start"].min())
    return out


def ae_matrix(cap):
    """Return the autoencoder feature builder: hashed tokens plus scaled action counts."""
    return lambda events, size: features.ae_matrix_with_counts(events, size, optc_ecar.COUNT_COLUMNS, cap)


# EVIDENCE ------

def seed_points(procs, dcfg, seed):
    """Return calibrated points per source for one seed (cached raw scores)."""
    c = optc_ecar.cfg()
    days, root = c["lodo_days"], optc_ecar.cache_root()
    raw, _ = evidence_cache.seedless(procs, days, dcfg, 7, root)
    raw = dict(raw, autoencoder=evidence_cache.autoencoder(
        procs, days, dcfg, seed, root, ae_matrix(c["count_cap"]), f"optc-counts-{c['feature_window_s']}"))
    return ev.lodo_points(raw, procs, days, dcfg["calibrated"])


# STREAMS ------

def host_streams(procs):
    """Return {host: time-ordered positions of its test stream (attacks included)}."""
    out = {}
    t = procs["t"].to_numpy()
    for h, idx in procs[procs["split"] == "test"].groupby("host").indices.items():
        pos = np.flatnonzero((procs["split"] == "test").to_numpy())[idx]
        out[h] = pos[np.argsort(t[pos], kind="stable")]
    return out


# ONE SEED ------

def seed_run(procs, pts, parent, names, scfg, ccfg, unit_pos, first, allow):
    """Return 1x outcomes, sensitivity outcomes and false alerts for one seed."""
    days = optc_ecar.cfg()["lodo_days"]
    cooldown, budgets = ccfg["alert_cooldown_s"], ccfg["budgets_per_host_week"]
    oof = np.isin(procs["day"].to_numpy(), days)
    oof_hw = ev.host_weeks(procs, oof, 7)
    full = ev.fuse_points(pts, scfg["fusion"], ccfg["fusion"]["cap"])
    params = ev.fit_params(procs, full, oof, ccfg["accumulators"], ccfg["fusion"]["cap"])
    oof_scores = ev.accumulate(procs, full, oof, names, params, parent)
    thr = {n: {b: v[0] for b, v in ev.budget_thresholds(procs, oof_scores[n], oof, budgets, oof_hw,
                                                         cooldown).items()} for n in names}
    t = procs["t"].to_numpy()
    is_attack = procs["label"].to_numpy() == "attack"
    streams = host_streams(procs)
    out = {"thresholds": thr, "fa": {}, "x1": {}, "sens": {}, "dropped_steps": {}, "k": params["k"]}

    # 1x and false alerts on the recorded test streams
    for h, idx in streams.items():
        span = (t[idx].max() - t[idx].min()) / 86400
        bg = idx[~is_attack[idx]]
        bg_par = ev.local_parents(parent, bg)
        loc = ev.local_parents(parent, idx)
        for n in names:
            s_full = ev.run_stream(n, t[idx], full[idx], params, loc)
            s_bg = ev.run_stream(n, t[bg], full[bg], params, bg_par)
            for b in budgets:
                out["fa"][(n, b, h)] = len(alerts.state_episode_starts(t[bg], s_bg, thr[n][b], cooldown)) / span * 7
                for u, upos in unit_pos.items():
                    if not u.endswith(h):
                        continue
                    td, masked = ss.detection([(t[idx], s_full, np.isin(idx, upos))], thr[n][b], t[upos[0]],
                                              cooldown)
                    out["x1"][(n, b, u)] = ss.outcome(td, first[u], masked)
        for name, flags in allow.items():
            a_bg = flags[bg].astype(float)
            out["fa"][(name, 0, h)] = len(alerts.state_episode_starts(t[bg], a_bg, 1.0, cooldown)) / span * 7
            for u, upos in unit_pos.items():
                if u.endswith(h):
                    td, masked = ss.detection([(t[idx], flags[idx].astype(float), np.isin(idx, upos))], 1.0,
                                              t[upos[0]], cooldown)
                    out["x1"][(name, 0, u)] = ss.outcome(td, first[u], masked)

    # sensitivity: attack steps placed into the host's test stream without them
    for drop in scfg["ablations"]:
        evid = ev.fuse_points(pts, scfg["fusion"], ccfg["fusion"]["cap"], None if drop == "none" else drop)
        for u, upos in unit_pos.items():
            h = u.split("@")[1]
            bg = streams[h][~is_attack[streams[h]]]
            bg_par = ev.local_parents(parent, bg)
            cuts = np.flatnonzero(np.diff(t[upos]) > scfg["step_merge_s"]) + 1
            steps = np.split(upos, cuts)
            step_t = [t[s] for s in steps]
            anchor = pl.anchor_time(step_t[0][0], scfg["anchor_date"])
            for gap in scfg["gaps_s"]:
                placed = pl.place_steps(step_t, anchor, None if gap == "original" else float(gap))
                keep = [i for i, p in enumerate(placed) if p[-1] <= t[bg].max()]
                out["dropped_steps"][(u, str(gap))] = len(steps) - len(keep)
                rows = np.concatenate([steps[i] for i in keep])
                at = np.concatenate([placed[i] for i in keep])
                p0 = pl.place_time(first[u], step_t, placed)
                # steps never pass the stream's end, so the benign stream is used once (the period is unused)
                runs = ss.simulate(at, evid[rows], t[bg], full[bg], names, params, NO_REPEAT_S,
                                   ev.local_parents(parent, rows), bg_par)
                for n in names:
                    for b in budgets:
                        td, masked = ss.detection([runs[n]], thr[n][b], placed[0][0], cooldown)
                        out["sens"][(n, b, str(gap), drop, u)] = ss.outcome(td, p0, masked)
    return out


# AGGREGATION ------

def unit_summary(seed_outs, key, unit_names, prefix):
    """Return per-unit detection rate and mean TTD (minutes) over seeds for one (accumulator, budget, ...)."""
    out = {}
    for u in unit_names:
        res = [so[key][prefix + (u,)] for so in seed_outs]
        det = [r for r in res if r["detected"]]
        out[u] = {"rate": len(det) / len(res), "masked": sum(r["masked"] for r in det) / len(res),
                  "ttd_min": float(np.mean([r["ttd_s"] for r in det]) / 60) if det else None}
    return out


def scenario_summary(per_unit):
    """Return per-scenario detection: detected when any of its hosts is (rate is the max over hosts)."""
    out = {}
    for u, r in per_unit.items():
        sc = u.split("@")[0]
        cur = out.setdefault(sc, {"rate": 0.0, "ttd_min": None})
        cur["rate"] = max(cur["rate"], r["rate"])
        if r["ttd_min"] is not None:
            cur["ttd_min"] = r["ttd_min"] if cur["ttd_min"] is None else min(cur["ttd_min"], r["ttd_min"])
    return out


# MAIN ------

def main():
    """Run 1x and sensitivity over five seeds and write both reports."""
    dcfg = config.load()
    ccfg = dcfg["calibrated"]
    scfg = load_config()["experiments"]["optc_eval"]
    events, procs = frame()
    parent, _, _ = rl.lineage_parents(events, procs, optc_ecar.cfg()["lineage_roots"])
    names = ev.accumulator_names(ccfg["accumulators"]) + LINEAGE
    unit_pos = units(procs)
    first = first_actions(unit_pos)
    train = procs[procs["part"] == "train"]
    allow = {name: np.array(baselines.alerts(procs, baselines.build(train, key), key))
             for name, key in (("allow_name", baselines.name_key), ("allow_pair", baselines.pair_key))}
    print(f"{len(procs)} process creations; units {[(u, len(p)) for u, p in unit_pos.items()]}", flush=True)
    seed_outs = []
    for seed in dcfg["layer2_windows"]["seeds"]:
        seed_outs.append(seed_run(procs, seed_points(procs, dcfg, seed), parent, names, scfg, ccfg, unit_pos,
                                  first, allow))
        print(f"seed {seed} done", flush=True)
    write_reports(seed_outs, names, unit_pos, procs, scfg, ccfg)


def write_reports(seed_outs, names, unit_pos, procs, scfg, ccfg):
    """Aggregate over seeds and write the 1x and sensitivity reports."""
    budgets = ccfg["budgets_per_host_week"]
    unit_names = list(unit_pos)
    hosts = sorted({u.split("@")[1] for u in unit_names} | set(procs["host"].unique()))
    fa = {f"{n}/{b}/{h}": float(np.mean([so["fa"][(n, b, h)] for so in seed_outs]))
          for (n, b, h) in seed_outs[0]["fa"]}
    x1 = {}
    for n in names + ["allow_name", "allow_pair"]:
        for b in ([0] if n.startswith("allow") else budgets):
            per_unit = unit_summary(seed_outs, "x1", unit_names, (n, b))
            x1[f"{n}/{b}"] = {"units": per_unit, "scenarios": scenario_summary(per_unit)}
    sens = {}
    for n in names:
        for b in budgets:
            for g in scfg["gaps_s"]:
                for d in scfg["ablations"]:
                    per_unit = unit_summary(seed_outs, "sens", unit_names, (n, b, str(g), d))
                    sens[f"{n}/{b}/{g}/{d}"] = {"units": per_unit, "scenarios": scenario_summary(per_unit)}
    setup = {"seeds": len(seed_outs), "units": {u: int(len(p)) for u, p in unit_pos.items()}, "budgets": budgets,
             "hosts": hosts, "accumulators": names, "gaps_s": scfg["gaps_s"], "ablations": scfg["ablations"],
             "step_merge_s": scfg["step_merge_s"], "anchor_date": scfg["anchor_date"],
             "dropped_steps": {f"{u}/{g}": int(np.mean([so["dropped_steps"][(u, g)] for so in seed_outs]))
                               for (u, g) in seed_outs[0]["dropped_steps"]},
             "thresholds": {f"{n}/{b}": float(np.mean([so["thresholds"][n][b] for so in seed_outs]))
                            for n in names for b in budgets}}
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    X1_JSON.write_text(json.dumps({"setup": setup, "false_alerts": fa, "x1": x1}, indent=1), encoding="utf-8")
    SENS_JSON.write_text(json.dumps({"setup": setup, "sensitivity": sens}, indent=1), encoding="utf-8")
    write_x1_md(setup, fa, x1)
    write_sens_md(setup, sens)
    print(X1_MD.read_text(encoding="utf-8"))


# REPORT ------

def fmt(r):
    """Format one unit or scenario cell: detection rate, masked share, TTD."""
    if r["rate"] == 0:
        return "0"
    out = f"{r['rate']:.1f}"
    if r.get("masked"):
        out += f" [{r['masked']:.1f}m]"
    return out + (f" ({r['ttd_min']:.0f} min)" if r["ttd_min"] is not None else "")


def write_x1_md(setup, fa, x1):
    """Write the 1x tables: per unit and scenario, plus false alerts per host."""
    units_, hosts = list(setup["units"]), setup["hosts"]
    scen = sorted({u.split("@")[0] for u in units_})
    lines = ["# Accumulators on OpTC at 1x", "",
             f"Five hosts, test Sep 20-25, {setup['seeds']} seeds. Units (scenario@host, observable labeled "
             "processes): " + ", ".join(f"{u} ({n})" for u, n in setup["units"].items()) + ". Each cell: detection "
             "rate over seeds, [masked share], (mean TTD from the unit's first labeled malicious process). "
             "Scenario columns: detected when any of its hosts is. False alerts: state episodes per host-week on "
             "the test stream with labeled processes removed. Allowlists have no budget.", ""]
    for b in setup["budgets"] + [0]:
        rows = [k for k in x1 if k.endswith(f"/{b}")]
        if not rows:
            continue
        title = "Allowlists" if b == 0 else f"Budget {b}/host-week"
        lines += [f"## {title}", "",
                  "| Accumulator | " + " | ".join(units_) + " | " + " | ".join(scen) + " | "
                  + " | ".join(f"FA {h[-4:]}" for h in hosts) + " |",
                  "|---|" + "---|" * (len(units_) + len(scen) + len(hosts))]
        for k in rows:
            n = k.split("/")[0]
            cells = [fmt(x1[k]["units"][u]) for u in units_] + [fmt(x1[k]["scenarios"][s]) for s in scen]
            cells += [f"{fa.get(f'{n}/{b}/{h}', float('nan')):.1f}" for h in hosts]
            lines.append(f"| {n} | " + " | ".join(cells) + " |")
        lines.append("")
    X1_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_sens_md(setup, sens):
    """Write the sensitivity tables: units detected (of the units) per accumulator and gap, per budget/ablation."""
    units_ = list(setup["units"])
    gap_label = {"original": "original", "60": "1 min", "600": "10 min", "3600": "1 h", "21600": "6 h",
                 "86400": "24 h"}
    lines = ["# Score-level sensitivity on OpTC", "",
             f"{setup['seeds']} seeds. Attack steps (labeled processes less than {setup['step_merge_s']} s apart) "
             f"placed into the host's own test stream without them, from {setup['anchor_date']} at the original "
             "time of day. No repetition of the benign stream: steps past its end are dropped. Each cell: units "
             f"detected of {len(units_)} (sum of per-unit rates) [masked] and the median over units of the mean "
             "TTD in minutes.", "",
             "Steps dropped for running past the end of the test data: "
             + ", ".join(f"{k}: {v}" for k, v in setup["dropped_steps"].items() if v) + ".", ""]
    for b in setup["budgets"]:
        for d in setup["ablations"]:
            title = "all sources" if d == "none" else f"without {d}"
            lines += [f"## Budget {b}/host-week, {title}", "",
                      "| Accumulator | " + " | ".join(gap_label[str(g)] for g in setup["gaps_s"]) + " |",
                      "|---|" + "---|" * len(setup["gaps_s"])]
            for n in setup["accumulators"]:
                cells = []
                for g in setup["gaps_s"]:
                    u = sens[f"{n}/{b}/{g}/{d}"]["units"]
                    det = sum(r["rate"] for r in u.values())
                    masked = sum(r["masked"] for r in u.values())
                    ttds = [r["ttd_min"] for r in u.values() if r["ttd_min"] is not None]
                    cell = f"{det:.1f}"
                    if masked:
                        cell += f" [{masked:.1f}m]"
                    if ttds:
                        cell += f" ({np.median(ttds):.0f} min)"
                    cells.append(cell)
                lines.append(f"| {n} | " + " | ".join(cells) + " |")
            lines.append("")
    SENS_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
