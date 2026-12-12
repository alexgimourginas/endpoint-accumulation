"""Score-level sensitivity of the accumulators on ATLASv2: attack evidence re-placed into real benign test streams.

No event log is modified. For each attack capture, the per-event evidence points the detectors already produce
on its observable attack process creations are put back on a timeline: inside the host's real Jul 18-19 benign
test score stream, at the attack's original time of day, with the steps spaced by fixed gaps, optionally with
one evidence source zeroed and optionally split across h1 and h2. Thresholds come from leave-one-day-out
calibration on Jul 15-17 and are never refit per attack.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
import sys

import numpy as np
import pandas as pd

from device_research import evidence as ev
from device_research import evidence_cache
from device_research import placement as pl
from device_research.experiments.v2_calibrated_1x import process_frame
from device_research.loaders import atlasv2
from device_research.settings import REPO_ROOT, load_config
from score.device import alerts, config


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "score_sensitivity.json"
MD_FILE = RESULTS_DIR / "score_sensitivity.md"
HOSTS = pl.HOSTS


# SIMULATION ------

def simulate(attack_t, attack_e, bg_t, bg_e, names, params, period, attack_par=None, bg_par=None, attack_ids=None,
             bg_ids=None):
    """Return {accumulator: scores on the attack events} after splicing them into the benign stream.

    attack_par and bg_par (local parent positions, -1 for none) keep each side's lineage links; attack steps
    never get a benign parent, so a placed attack keeps exactly its own parent-child links. attack_ids and bg_ids
    (global row positions) travel with the events for the accumulators that look up per-process data (RBA).
    """
    if bg_par is None:
        t_b, e_b = pl.tiled(bg_t, bg_e, attack_t.max(), period)
        par = None
    else:
        t_b, e_b, p_b = pl.tiled(bg_t, bg_e, attack_t.max(), period, bg_par)
        par = np.concatenate([p_b, np.where(attack_par >= 0, attack_par + len(t_b), -1)])
    t = np.concatenate([t_b, attack_t])
    e = np.concatenate([e_b, attack_e])
    is_attack = np.concatenate([np.zeros(len(t_b), bool), np.ones(len(attack_t), bool)])
    order = np.argsort(t, kind="stable")
    t, e, is_attack = t[order], e[order], is_attack[order]
    ids = None
    if bg_ids is not None:
        ids_b = pl.tiled(bg_t, np.asarray(bg_ids), attack_t.max(), period)[1]
        ids = np.concatenate([ids_b, np.asarray(attack_ids)])[order]
    if par is not None:
        rank = np.empty(len(order), dtype=int)
        rank[order] = np.arange(len(order))
        par = par[order]
        par = np.where(par >= 0, rank[np.maximum(par, 0)], -1)
    out = {}
    for n in names:
        s = ev.run_stream(n, t, e, params, par, ids)
        out[n] = (t, s, is_attack)
    return out


def detection(runs, thr, first_step_t, cooldown_s):
    """Return (detection time or None, masked) over host runs: first attack event at or above threshold.

    masked: the alert episode open at that time started on benign activity before the attack's first step.
    """
    best, masked = None, False
    for t, s, is_attack in runs:
        hit = np.flatnonzero(is_attack & (s >= thr))
        if len(hit) == 0:
            continue
        td = t[hit[0]]
        if best is None or td < best:
            starts = alerts.state_episode_starts(t, s, thr, cooldown_s)
            opened = starts[starts <= td].max()
            best, masked = td, bool(opened < first_step_t)
    return best, masked


# ONE SEED ------

def seed_run(procs, pts, scfg, ccfg, days, captures, first_actions, oof_hw, test_spans, names=None, parent=None):
    """Return per-cell attack outcomes and per-host false alerts for one seed's evidence points.

    names defaults to the windowed and sequential accumulators; parent (global lineage parent per process) is
    needed when names include the lineage accumulators.
    """
    acfg = ccfg["accumulators"]
    names = names or ev.accumulator_names(acfg)
    cooldown, budgets = ccfg["alert_cooldown_s"], ccfg["budgets_per_host_week"]
    oof = np.isin(procs["day"].to_numpy(), days)
    full = ev.fuse_points(pts, scfg["fusion"], ccfg["fusion"]["cap"])
    params = ev.fit_params(procs, full, oof, acfg, ccfg["fusion"]["cap"])
    oof_scores = ev.accumulate(procs, full, oof, names, params, parent)
    thr = {n: {b: v[0] for b, v in ev.budget_thresholds(procs, oof_scores[n], oof, budgets, oof_hw,
                                                         cooldown).items()} for n in names}

    t_all = procs["t"].to_numpy()
    out = {"thresholds": thr, "fa": {}, "cells": {}, "k": params["k"]}

    # false alerts on the untouched benign test streams
    bg = {h: pl.background(procs, h) for h in HOSTS}
    bg_par = {h: ev.local_parents(parent, bg[h]) for h in HOSTS}
    for n in names:
        for h in HOSTS:
            s = ev.run_stream(n, t_all[bg[h]], full[bg[h]], params, bg_par[h])
            for b in budgets:
                count = len(alerts.state_episode_starts(t_all[bg[h]], s, thr[n][b], cooldown))
                out["fa"][(n, b, h)] = count / test_spans[h] * scfg["days_per_week"]

    is_attack_row = procs["label"].to_numpy() == "attack"
    capture_col = procs["capture_id"].to_numpy()
    for drop in scfg["ablations"]:
        evid = ev.fuse_points(pts, scfg["fusion"], ccfg["fusion"]["cap"], None if drop == "none" else drop)
        # attacker-side ablation: only attack rows lose the source, benign rows keep full evidence
        mixed = np.where(is_attack_row, evid, full)

        # reference: the attack in its own capture stream, as recorded (1x)
        cap_mask = procs["part"].to_numpy() == "attack"
        in_cap = ev.accumulate(procs, mixed, cap_mask, names, params, parent)
        for capture in captures:
            m = (capture_col == capture) & is_attack_row
            steps = pl.attack_steps(procs, capture, scfg["step_merge_s"])
            t0 = first_actions.get(capture, t_all[steps[0][0]])
            for n in names:
                for b in budgets:
                    hit = m & (in_cap[n] >= thr[n][b])
                    td = t_all[hit].min() if hit.any() else None
                    out["cells"][(n, b, "in_capture", drop, "single", capture)] = outcome(td, t0, False)

        for capture in captures:
            home = capture.split("-")[0]
            steps = pl.attack_steps(procs, capture, scfg["step_merge_s"])
            step_t = [t_all[s] for s in steps]
            t0 = first_actions.get(capture, step_t[0][0])
            anchor = pl.anchor_time(step_t[0][0], scfg["anchor_date"])
            for gap in scfg["gaps_s"]:
                placed = pl.place_steps(step_t, anchor, None if gap == "original" else float(gap))
                p0 = pl.place_time(t0, step_t, placed)
                for spread in scfg["spreads"]:
                    hosts = pl.assign_hosts(len(steps), home, spread)
                    per_host = {}
                    for h in HOSTS:
                        sel = [i for i, x in enumerate(hosts) if x == h]
                        if sel:
                            at = np.concatenate([placed[i] for i in sel])
                            rows = np.concatenate([steps[i] for i in sel])
                            # links to steps placed on the other host, or to non-attack processes, are dropped
                            ap = ev.local_parents(parent, rows)
                            per_host[h] = simulate(at, mixed[rows], t_all[bg[h]], full[bg[h]], names, params,
                                                   scfg["tile_period_s"], ap, bg_par[h])
                    for n in names:
                        runs = [per_host[h][n] for h in per_host]
                        for b in budgets:
                            td, masked = detection(runs, thr[n][b], placed[0][0], cooldown)
                            out["cells"][(n, b, str(gap), drop, spread, capture)] = outcome(td, p0, masked)
    return out


def outcome(td, t0, masked):
    """Return one attack's outcome: detected, TTD from the first malicious action (0 if earlier), flags."""
    if td is None:
        return {"detected": False, "ttd_s": None, "pre_action": False, "masked": False}
    return {"detected": True, "ttd_s": float(max(0.0, td - t0)), "pre_action": bool(td < t0), "masked": masked}


# AGGREGATION ------

def mean_std(vals):
    """Return {mean, std} of the non-missing values, or None."""
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    return {"mean": float(np.mean(vals)), "std": float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0}


def summarize(seed_outs, captures):
    """Collapse per-seed attack outcomes into one entry per (accumulator, budget, gap, ablation, spread)."""
    cells = {}
    for key in seed_outs[0]["cells"]:
        cells.setdefault(key[:5], None)
    out = {}
    for key in cells:
        per_seed = []
        for so in seed_outs:
            res = [so["cells"][key + (c,)] for c in captures]
            det = [r for r in res if r["detected"]]
            per_seed.append({
                "detected": len(det),
                "median_ttd_min": float(np.median([r["ttd_s"] for r in det]) / 60) if det else None,
                "pre_action": sum(r["pre_action"] for r in det),
                "masked": sum(r["masked"] for r in det),
                "per_attack": {c: r["detected"] for c, r in zip(captures, res)},
            })
        out[key] = {
            "detected": mean_std([p["detected"] for p in per_seed]),
            "median_ttd_min": mean_std([p["median_ttd_min"] for p in per_seed]),
            "pre_action": mean_std([p["pre_action"] for p in per_seed]),
            "masked": mean_std([p["masked"] for p in per_seed]),
            "attack_detect_rate": {c: float(np.mean([p["per_attack"][c] for p in per_seed])) for c in captures},
        }
    return out


def nest(flat):
    """Turn {(a, b, c, ...): v} into nested dicts for JSON."""
    out = {}
    for key, v in flat.items():
        d = out
        for k in key[:-1]:
            d = d.setdefault(str(k), {})
        d[str(key[-1])] = v
    return out


# REPORT ------

def cell(r):
    """Format detected, masked detections and median TTD for one matrix cell."""
    det = r["detected"]["mean"]
    masked = r["masked"]["mean"] if r["masked"] else 0.0
    ttd = r["median_ttd_min"]
    out = f"{det:.1f}"
    if masked:
        out += f" [{masked:.1f}m]"
    return out + (f" ({ttd['mean']:.0f} min)" if ttd else "")


def write_markdown(report, md_file=MD_FILE, title="Score-level sensitivity of the accumulators on ATLASv2",
                   extra=()):
    """Write the setup, false alerts and the accumulator x gap tables per budget, ablation and spread.

    `extra` lines go after the setup paragraphs, before the tables.
    """
    s = report["setup"]
    gaps = ["in_capture"] + [str(g) for g in s["gaps_s"]]
    gap_label = {"in_capture": "1x in capture", "original": "original gaps", "60": "1 min", "600": "10 min",
                 "3600": "1 h", "21600": "6 h"}
    lines = [
        f"# {title}", "",
        f"Seeds {s['seeds']}. Fusion {s['fusion']}. Thresholds by leave-one-day-out over {', '.join(s['lodo_days'])} "
        f"({s['oof_host_weeks']:.3f} pooled held-out host-weeks; budgets "
        + ", ".join(f"{b}/host-week allow {a}" for b, a in s["allowed"].items())
        + f" alerts). Detectors for test refit on all three days. Alert episodes are state based "
        f"(cool-down {s['cooldown_s']} s). Test background: Jul 18-19 per host. {s['n_attacks']} attacks.", "",
        "Each cell: attacks detected of 16 (mean over seeds); in square brackets, how many of those are masked "
        "(`m`): the host was already in an alert episode opened by benign activity before the attack's first "
        "step, so the attack adds nothing an analyst would see as new; in round brackets, the median time to "
        "detect from the first malicious action (first Security connection to attacker infrastructure). "
        "Detection: an attack step's accumulated score reaches the threshold. Detections before the first "
        "malicious action (on REAPr-labeled processes such as the browser launch) count with TTD 0. "
        "Unmasked detections = detected minus masked.", "",
        "Gaps: `1x in capture` runs the accumulator over the original attack capture (its own benign events "
        "included). Every other column re-places only the attack steps' evidence into the real benign test "
        "stream at the attack's original time of day; `original gaps` keeps the recorded spacing, the others "
        f"set every inter-step gap to the given value. Steps are bursts of attack process creations less than "
        f"{s['step_merge_s']} s apart.", "",
        "Ablation zeroes one evidence source on the attack steps only, as an attacker who removes that signal "
        "(for example novelty by masquerading as a known image) would; benign streams and thresholds are "
        "unchanged. Split puts alternate steps on h1 and h2.", "",
        *extra,
        "## False alerts per host-week on the benign test streams (mean over seeds)", "",
        "| Accumulator | " + " | ".join(f"B{b} h1 | B{b} h2" for b in s["budgets"]) + " |",
        "|---|" + "---|---|" * len(s["budgets"]),
    ]
    for n in s["accumulators"]:
        row = []
        for b in s["budgets"]:
            for h in HOSTS:
                row.append(f"{report['false_alerts'][n][str(b)][h]['mean']:.1f}")
        lines.append(f"| {n} | " + " | ".join(row) + " |")
    m = report["matrix"]
    for b in s["budgets"]:
        for spread in s["spreads"]:
            for drop in s["ablations"]:
                title = "all sources" if drop == "none" else f"without {drop}"
                lines += ["", f"## Budget {b}/host-week, {spread} host, {title}", "",
                          "| Accumulator | " + " | ".join(gap_label[g] for g in gaps) + " |",
                          "|---|" + "---|" * len(gaps)]
                for n in s["accumulators"]:
                    row = []
                    for g in gaps:
                        if g == "in_capture" and spread != "single":
                            row.append("-")
                        else:
                            row.append(cell(m[n][str(b)][g][drop][spread]))
                    lines.append(f"| {n} | " + " | ".join(row) + " |")
    md_file.write_text("\n".join(lines) + "\n", encoding="utf-8")


# MAIN ------

def main():
    """Run the score-level sensitivity matrix over all seeds and write JSON and Markdown results.

    With --report-only, rewrite the Markdown from the saved JSON.
    """
    if "--report-only" in sys.argv:
        write_markdown(json.loads(JSON_FILE.read_text(encoding="utf-8")))
        print(MD_FILE.read_text(encoding="utf-8"))
        return
    days = load_config()["atlasv2"]["lodo_days"]
    report = run(ev.add_lodo_columns(process_frame(), days))
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


def run(procs, names=None, parent=None):
    """Return the sensitivity report over all seeds for the given accumulators (default: the non-lineage ones).

    parent: lineage parent position per process, required when names include the lineage accumulators.
    """
    dcfg = config.load()
    ccfg = dcfg["calibrated"]
    rcfg = load_config()
    scfg = rcfg["experiments"]["score_sensitivity"]
    days = rcfg["atlasv2"]["lodo_days"]
    dpw = scfg["days_per_week"]
    names = names or ev.accumulator_names(ccfg["accumulators"])

    oof =np.isin(procs["day"].to_numpy(), days)
    oof_hw = ev.host_weeks(procs, oof, dpw)
    t = procs["t"].to_numpy()
    test_spans = {h: (t[pl.background(procs, h)].max() - t[pl.background(procs, h)].min()) / 86400 for h in HOSTS}
    captures = sorted(procs.loc[procs["part"] == "attack", "capture_id"].unique())
    fa_frame = atlasv2.load_first_actions()
    first_actions = {r.capture_id: r.first_action.timestamp() for r in fa_frame.itertuples()
                     if pd.notna(r.first_action)}
    print(f"{len(procs)} process creations; {oof_hw:.3f} OOF host-weeks; test spans {test_spans}", flush=True)

    raw_fixed, sigma_info = evidence_cache.seedless(procs, days, dcfg, dpw)
    print(f"Sigma and novelty done: {sigma_info['rules_fired']} rules fired", flush=True)
    seeds = dcfg["layer2_windows"]["seeds"]
    seed_outs = []
    for seed in seeds:
        raw = dict(raw_fixed, autoencoder=evidence_cache.autoencoder(procs, days, dcfg, seed))
        pts = ev.lodo_points(raw, procs, days, ccfg)
        seed_outs.append(seed_run(procs, pts, scfg, ccfg, days, captures, first_actions, oof_hw, test_spans,
                                  names, parent))
        print(f"seed {seed} done", flush=True)

    budgets = ccfg["budgets_per_host_week"]
    fa = {(n, b, h): mean_std([so["fa"][(n, b, h)] for so in seed_outs])
          for n in names for b in budgets for h in HOSTS}
    thresholds = {(n, b): mean_std([so["thresholds"][n][b] if np.isfinite(so["thresholds"][n][b]) else None
                                    for so in seed_outs]) for n in names for b in budgets}
    steps = {c: len(pl.attack_steps(procs, c, scfg["step_merge_s"])) for c in captures}
    report = {
        "setup": {"seeds": seeds, "fusion": scfg["fusion"], "lodo_days": days, "oof_host_weeks": oof_hw,
                  "budgets": budgets, "allowed": {b: int(np.floor(b * oof_hw)) for b in budgets},
                  "cooldown_s": ccfg["alert_cooldown_s"], "gaps_s": scfg["gaps_s"],
                  "ablations": scfg["ablations"], "spreads": scfg["spreads"], "accumulators": names,
                  "step_merge_s": scfg["step_merge_s"], "anchor_date": scfg["anchor_date"],
                  "tile_period_s": scfg["tile_period_s"], "test_spans_days": test_spans,
                  "n_attacks": len(captures), "steps_per_attack": steps,
                  "cusum_k": mean_std([so["k"] for so in seed_outs]), "sigma": sigma_info,
                  "first_action": {r.capture_id: {"time": str(r.first_action), "endpoint": r.endpoint,
                                                  "application": r.application} for r in fa_frame.itertuples()}},
        "captures": captures,
        "thresholds": nest(thresholds),
        "false_alerts": nest(fa),
        "matrix": nest(summarize(seed_outs, captures)),
    }
    return report


if __name__ == "__main__":
    main()
