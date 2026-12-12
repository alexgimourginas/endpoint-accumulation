"""Hybrid detector on ATLASv2 and OpTC: 1x and score-level sensitivity for the final candidate set.

Accumulators: event-only, v1 chain, fixed 1 h window, CUSUM, the lineage variant chosen on calibration days
(lineage_selection.json), the same variant with the other root set, lineage with cross-host links, the hybrid
(event-only OR lineage, budget split per config) and the hybrid with cross-host lineage. The hybrid split sweep is
reported separately. Five seeds from the evidence cache; thresholds from leave-one-day-out calibration.

Lineage of attack processes depends only on their own ancestors (no time decay), so in the sensitivity runs the
attack's lineage scores are computed once from its own processes and only the benign background, masking and
the time-dependent accumulators change with placement. Cross-host links: OpTC from lateral-port flows;
ATLASv2's split spread is built at the score level from steps recorded on one host, so no recorded connection joins
the moved steps; the link that the split breaks is restored as a modeled cross-host link (the attacker is assumed
to move with a qualifying flow just before the next step).
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import gzip
import json
import sys

import numpy as np

from device_research import evidence as ev
from device_research import hybrid as hy
from device_research import placement as pl
from device_research import prior_baselines as pb
from device_research.experiments import score_sensitivity as ss
from device_research.settings import REPO_ROOT, data_dir, load_config
from score.device import alerts, config, lineage


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
SELECTION = RESULTS_DIR / "lineage_selection.json"
# rba, rba_centered and nodlink: named prior-work baselines (device_research/prior_baselines.py)
BASE = ["none", "v1_600s", "fixed_3600s", "cusum"] + pb.NAMES
LINEAGE = ["lineage", "lineage_alt", "lineage_x"]
HYBRID = ["hybrid", "hybrid_x"]
NO_REPEAT_S = 1e12


def sweep_name(share):
    """Return the accumulator name of one hybrid split in the sweep."""
    return f"hybrid@{share:g}"


# SETUP ------

def setup(ds, dcfg):
    """Return the selected spec, parent arrays per lineage accumulator and the attack set."""
    sel = json.loads(SELECTION.read_text(encoding="utf-8"))["datasets"][ds.name]["selected"]
    spec = (sel["variant"], sel["m"])
    lcfg = dcfg["lineage"]
    roots = {"rule": ds.rule_roots, "os": lcfg["os_roots"]}
    alt = "rule" if sel["roots"] == "os" else "os"
    raw = hy.raw_parents(ds)
    par = hy.local_parents(ds, raw, roots[sel["roots"]])
    par_alt = hy.local_parents(ds, raw, roots[alt])
    cross = hy.cross_parents(ds, dcfg["cross_host"])
    return {"spec": spec, "roots": sel["roots"], "alt_roots": alt, "name": sel["name"],
            "parents": {"lineage": [par], "lineage_alt": [par_alt], "lineage_x": [par, cross]},
            "cross_used": {"lineage": False, "lineage_alt": False, "lineage_x": True}, "cross": cross}


def scores_on(ds, su, mask, evidence, P, params):
    """Return {accumulator: scores} for the base and lineage accumulators over the streams under the mask."""
    out = ev.accumulate(ds.procs, evidence, mask, BASE, params)
    for n in LINEAGE:
        g = hy.groups(ds, mask, su["cross_used"][n])
        out[n] = hy.lineage_scores(su["spec"], evidence, P, su["parents"][n], g)
    return out


# ATTACK LINEAGE FOR PLACEMENT ------

def attack_lineage(ds, su, evidence, P, unit_rows, step_host):
    """Return {lineage accumulator: scores on the unit's rows}, from the attack processes' own links only.

    step_host maps each unit row to the host its step is placed on. Local links to non-attack processes or to
    rows placed on another host are dropped; lineage_x restores links across hosts as cross-host links, and on
    OpTC also keeps the flow-based cross-host parents that point to attack processes (any unit).
    """
    lab = ds.procs["label"].to_numpy() == "attack"
    t = ds.procs["t"].to_numpy()
    out = {}
    for n in LINEAGE:
        local = su["parents"][n][0]
        rows = set(unit_rows)
        ancestors = []
        if n == "lineage_x":
            # attack rows on other hosts that are cross-host ancestors of this unit (OpTC: 0201 for 0402)
            frontier = [su["cross"][r] for r in unit_rows if su["cross"][r] >= 0 and lab[su["cross"][r]]]
            while frontier:
                a = frontier.pop()
                if a in rows or a in ancestors:
                    continue
                ancestors.append(a)
                for nxt in (local[a], su["cross"][a]):
                    if nxt >= 0 and lab[nxt]:
                        frontier.append(nxt)
        idx = np.array(sorted(list(unit_rows) + ancestors, key=lambda r: t[r]), dtype=int)
        pos = {r: i for i, r in enumerate(idx)}
        host_of = {r: step_host.get(r) for r in idx}
        lp = np.full(len(idx), -1, dtype=int)
        cp = np.full(len(idx), -1, dtype=int)
        for i, r in enumerate(idx):
            p = local[r]
            if p >= 0 and p in pos and lab[p]:
                if host_of[p] is None or host_of[r] is None or host_of[p] == host_of[r]:
                    lp[i] = pos[p]
                elif n == "lineage_x":
                    cp[i] = pos[p]
            if n == "lineage_x":
                c = su["cross"][r]
                if c >= 0 and c in pos and lab[c]:
                    cp[i] = pos[c]
        s = lineage.variant_scores(su["spec"][0], evidence[idx], P[idx], [lp, cp], su["spec"][1])
        out[n] = {r: s[pos[r]] for r in unit_rows}
    return out


# ONE SEED ------

def prior_params(ds, dcfg, pts, sig, oof, drop=None):
    """Return the RBA and NODLINK parameters for one seed (alerts without the dropped source on attack rows)."""
    rcfg = dcfg["prior_baselines"]["rba"]
    lab = ds.procs["label"].to_numpy() == "attack"
    alerts = pb.alerts_per_row(len(ds.procs), sig[0], sig[1], pts, rcfg, drop, lab)
    return {"rba": pb.fit(ds.procs, alerts, oof, ds.days, ev.stream_indices, rcfg),
            "nodlink": dcfg["prior_baselines"]["nodlink"]}


def delayed(td, n, dcfg):
    """Return a detection time with the detector's decision delay (rba_centered waits for its window)."""
    return None if td is None else td + pb.delay_s(n, dcfg["prior_baselines"]["rba"])


def calibrate(ds, su, dcfg, pts, sig):
    """Return one seed's evidence, accumulator parameters and every threshold, set on the calibration days.

    sig: the dataset's Sigma hits and rule levels (prior_baselines.sigma_inputs), for RBA's alerts.
    """
    ccfg, hcfg = dcfg["calibrated"], dcfg["hybrid"]
    budgets, cooldown = ccfg["budgets_per_host_week"], ccfg["alert_cooldown_s"]
    procs = ds.procs
    oof = np.isin(procs["day"].to_numpy(), ds.days)
    oof_hw = ev.host_weeks(procs, oof, 7)
    full = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"])
    P = np.column_stack([pts[s] for s in ev.SOURCES])
    params = ev.fit_params(procs, full, oof, ccfg["accumulators"], ccfg["fusion"]["cap"])
    params.update(prior_params(ds, dcfg, pts, sig, oof))

    oof_s = scores_on(ds, su, oof, full, P, params)
    thr = {n: {b: v[0] for b, v in ev.budget_thresholds(procs, oof_s[n], oof, budgets, oof_hw, cooldown).items()}
           for n in BASE + LINEAGE}
    shares = sorted(set(hcfg["event_share_sweep"]) | {hcfg["event_share"]})
    hthr = {}
    for b in budgets:
        for sh in shares:
            hthr[("lineage", sh, b)] = hy.hybrid_thresholds(ds, oof_s["none"], oof_s["lineage"], oof, b, oof_hw,
                                                            cooldown, sh)
        hthr[("lineage_x", hcfg["event_share"], b)] = hy.hybrid_thresholds(
            ds, oof_s["none"], oof_s["lineage_x"], oof, b, oof_hw, cooldown, hcfg["event_share"])
    hybrids = {"hybrid": ("lineage", hcfg["event_share"]), "hybrid_x": ("lineage_x", hcfg["event_share"])}
    hybrids.update({sweep_name(sh): ("lineage", sh) for sh in shares})
    return {"oof": oof, "full": full, "P": P, "params": params, "thr": thr, "hthr": hthr, "hybrids": hybrids}


def seed_run(ds, su, dcfg, pts, sig):
    """Return thresholds, false alerts, 1x outcomes and sensitivity outcomes for one seed.

    sig: the dataset's Sigma hits and rule levels (prior_baselines.sigma_inputs), for RBA's alerts.
    """
    ccfg = dcfg["calibrated"]
    budgets, cooldown = ccfg["budgets_per_host_week"], ccfg["alert_cooldown_s"]
    procs = ds.procs
    t = procs["t"].to_numpy()
    lab = procs["label"].to_numpy() == "attack"
    cal = calibrate(ds, su, dcfg, pts, sig)
    oof, full, P, params = cal["oof"], cal["full"], cal["P"], cal["params"]
    thr, hthr, hybrids = cal["thr"], cal["hthr"], cal["hybrids"]
    names = BASE + LINEAGE + list(hybrids)

    def series(sc, n, b, rows):
        """Return (scores, threshold) of accumulator n at budget b on rows."""
        if n in hybrids:
            ln, sh = hybrids[n]
            te, tl = hthr[(ln, sh, b)]
            return hy.hybrid_score(sc["none"][rows], sc[ln][rows], te, tl), 1.0
        return sc[n][rows], thr[n][b]

    out = {"thr": thr, "hthr": {f"{k[0]}/{k[1]}/{k[2]}": v for k, v in hthr.items()}, "fa": {}, "fa_starts": {},
           "fa_days": {}, "x1": {},
           "sens": {}, "dropped": {}}

    # false alerts on the benign test streams (OpTC: host streams with the labeled processes removed)
    fa_mask = np.zeros(len(procs), bool)
    for rows in ds.fa_rows.values():
        fa_mask[rows] = True
    benign = scores_on(ds, su, fa_mask, full, P, params)
    for h, rows in ds.fa_rows.items():
        span = (t[rows].max() - t[rows].min()) / 86400
        # covered span per UTC day, so false alerts can be resampled by host-day
        day = (t[rows] // 86400).astype(int)
        out["fa_days"][h] = {int(d): float((t[rows][day == d].max() - t[rows][day == d].min()) / 86400)
                             for d in np.unique(day)}
        for n in names:
            for b in budgets:
                s, th = series(benign, n, b, rows)
                starts = alerts.state_episode_starts(t[rows], s, th, cooldown)
                out["fa"][(n, b, h)] = len(starts) / span * 7
                out["fa_starts"][(n, b, h)] = [float(x) for x in starts]

    test_mask = np.zeros(len(procs), bool)
    for rows in ds.x1_rows.values():
        test_mask[rows] = True
    test_mask |= fa_mask
    for drop in ["none"] + [a for a in dcfg_ablations() if a != "none"]:
        di = None if drop == "none" else ev.SOURCES.index(drop)
        evid = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"], None if drop == "none" else drop)
        mixed = np.where(lab, evid, full)
        Pm = P.copy()
        if di is not None:
            Pm[lab, di] = 0.0
        pdrop = params if drop == "none" else dict(params, rba=prior_params(ds, dcfg, pts, sig, oof, drop)["rba"])

        # 1x: the recorded streams
        test = scores_on(ds, su, test_mask, mixed, Pm, pdrop)
        for u, urows in ds.units.items():
            rows = ds.x1_rows[u]
            is_att = np.isin(rows, urows)
            for n in names:
                for b in budgets:
                    s, th = series(test, n, b, rows)
                    td, masked = ss.detection([(t[rows], s, is_att)], th, t[urows[0]], cooldown)
                    out["x1"][(n, b, drop, u)] = ss.outcome(delayed(td, n, dcfg), ds.first[u], masked)

        # sensitivity: attack steps placed into the benign test streams
        for u, urows in ds.units.items():
            home = ds.homes[u]
            cuts = np.flatnonzero(np.diff(t[urows]) > ds.sens["step_merge_s"]) + 1
            steps = np.split(urows, cuts)
            step_t = [t[s] for s in steps]
            anchor = pl.anchor_time(step_t[0][0], ds.sens["anchor_date"])
            for spread in ds.sens["spreads"]:
                hosts = pl.assign_hosts(len(steps), home, spread) if spread == "split" else [home] * len(steps)
                step_host = {r: hosts[i] for i, s in enumerate(steps) for r in s}
                att_lin = attack_lineage(ds, su, mixed, Pm, list(urows), step_host)
                for gap in ds.sens["gaps_s"]:
                    placed = pl.place_steps(step_t, anchor, None if gap == "original" else float(gap))
                    p0 = pl.place_time(ds.first[u], step_t, placed)
                    runs = {n: [] for n in names}
                    dropped = 0
                    for h in sorted(set(hosts)):
                        bg = ds.fa_rows[h]
                        sel = [i for i, x in enumerate(hosts) if x == h]
                        if ds.sens["tile_period_s"] is None:
                            keep = [i for i in sel if placed[i][-1] <= t[bg].max()]
                            dropped += len(sel) - len(keep)
                            sel = keep
                            period = NO_REPEAT_S
                        else:
                            period = ds.sens["tile_period_s"]
                        if not sel:
                            continue
                        rows = np.concatenate([steps[i] for i in sel])
                        at = np.concatenate([placed[i] for i in sel])
                        base_runs = ss.simulate(at, mixed[rows], t[bg], full[bg], BASE, pdrop, period,
                                                attack_ids=rows, bg_ids=bg)
                        for n in BASE:
                            runs[n].append(base_runs[n])
                        tb = pl.tiled(t[bg], benign["none"][bg], at.max(), period)[0]
                        order = None
                        comb = {}
                        for n in LINEAGE + ["none"]:
                            bs = pl.tiled(t[bg], benign[n][bg], at.max(), period)[1]
                            asc = mixed[rows] if n == "none" else np.array([att_lin[n][r] for r in rows])
                            tt = np.concatenate([tb, at])
                            sc = np.concatenate([bs, asc])
                            ia = np.concatenate([np.zeros(len(tb), bool), np.ones(len(at), bool)])
                            if order is None:
                                order = np.argsort(tt, kind="stable")
                            comb[n] = (tt[order], sc[order], ia[order])
                        for n in LINEAGE:
                            runs[n].append(comb[n])
                        for n, (ln, sh) in hybrids.items():
                            runs[n].append((comb["none"][0], {b: hy.hybrid_score(comb["none"][1], comb[ln][1],
                                                                                 *hthr[(ln, sh, b)])
                                                              for b in budgets}, comb["none"][2]))
                    out["dropped"][(u, str(gap), spread)] = dropped
                    for n in names:
                        for b in budgets:
                            if n in hybrids:
                                rs = [(tt, sc[b], ia) for tt, sc, ia in runs[n]]
                                th = 1.0
                            else:
                                rs, th = runs[n], thr[n][b]
                            td, masked = ss.detection(rs, th, placed[0][0], cooldown)
                            out["sens"][(n, b, str(gap), drop, spread, u)] = ss.outcome(delayed(td, n, dcfg), p0,
                                                                                         masked)
    return out


def dcfg_ablations():
    """Return the ablations (same list for both datasets)."""
    return load_config()["experiments"]["score_sensitivity"]["ablations"]


# AGGREGATION ------

def summarize(seed_outs, key, prefix, units):
    """Return detected (sum of per-unit rates), masked and median TTD over units for one cell."""
    det, masked, ttd = 0.0, 0.0, []
    per_unit = {}
    for u in units:
        res = [so[key][prefix + (u,)] for so in seed_outs]
        hits = [r for r in res if r["detected"]]
        rate = len(hits) / len(res)
        det += rate
        masked += sum(r["masked"] for r in hits) / len(res)
        if hits:
            ttd.append(float(np.mean([r["ttd_s"] for r in hits]) / 60))
        per_unit[u] = rate
    return {"detected": det, "masked": masked, "median_ttd_min": float(np.median(ttd)) if ttd else None,
            "per_unit": per_unit}


def report(ds, su, seed_outs, dcfg):
    """Aggregate over seeds into a JSON-ready report."""
    budgets = dcfg["calibrated"]["budgets_per_host_week"]
    names = [k for k in dict.fromkeys(n for (n, _, _) in seed_outs[0]["fa"])]
    units = list(ds.units)
    abl = ["none"] + [a for a in dcfg_ablations() if a != "none"]
    x1 = {f"{n}/{b}/{d}": summarize(seed_outs, "x1", (n, b, d), units) for n in names for b in budgets for d in abl}
    sens = {f"{n}/{b}/{g}/{d}/{sp}": summarize(seed_outs, "sens", (n, b, str(g), d, sp), units)
            for n in names for b in budgets for g in ds.sens["gaps_s"] for d in abl for sp in ds.sens["spreads"]}
    fa = {f"{n}/{b}/{h}": float(np.mean([so["fa"][(n, b, h)] for so in seed_outs]))
          for n in names for b in budgets for h in ds.fa_rows}
    dropped = {f"{u}/{g}/{sp}": int(np.mean([so["dropped"][(u, g, sp)] for so in seed_outs]))
               for (u, g, sp) in seed_outs[0]["dropped"]}
    return {"dataset": ds.name, "selected": su["name"], "alt_roots": su["alt_roots"], "units": units,
            "accumulators": names, "budgets": budgets, "ablations": abl, "gaps_s": ds.sens["gaps_s"],
            "spreads": ds.sens["spreads"], "x1": x1, "sensitivity": sens, "false_alerts": fa,
            "dropped_steps": {k: v for k, v in dropped.items() if v},
            "hybrid_thresholds": {k: [float(np.mean([so["hthr"][k][i] for so in seed_outs])) for i in (0, 1)]
                                  for k in seed_outs[0]["hthr"]}}


# REPORT ------

def write_markdown(r, path):
    """Write the 1x tables, the sensitivity tables and the hybrid sweep for one dataset."""
    n_units = len(r["units"])
    main = [n for n in r["accumulators"] if not n.startswith("hybrid@")]
    sweep = [n for n in r["accumulators"] if n.startswith("hybrid@")]
    hosts = sorted({k.split("/")[2] for k in r["false_alerts"]})
    glabel = {"original": "orig", "60": "1m", "600": "10m", "3600": "1h", "21600": "6h", "86400": "24h"}

    def cell(c):
        out = f"{c['detected']:.1f}"
        if c["masked"]:
            out += f" [{c['masked']:.1f}m]"
        return out + (f" ({c['median_ttd_min']:.0f}m)" if c["median_ttd_min"] is not None else "")

    lines = [f"# Hybrid detector on {r['dataset']}", "",
             f"Lineage = {r['selected']} (selected on calibration days; lineage_alt = same variant with the "
             f"{r['alt_roots']} roots; lineage_x = with cross-host links). hybrid = event-only OR lineage, "
             "budget split per config; hybrid_x uses lineage_x. Cells: units detected of "
             f"{n_units} (mean over 5 seeds) [masked] (median TTD in minutes).", ""]
    if r["dropped_steps"]:
        lines += ["Steps dropped (past the end of the real test data): "
                  + ", ".join(f"{k}: {v}" for k, v in r["dropped_steps"].items()) + ".", ""]
    lines += ["## 1x, all sources, and false alerts per host-week", "",
              "| Accumulator | " + " | ".join(f"B{b}" for b in r["budgets"]) + " | "
              + " | ".join(f"FA B{b} {h}" for b in r["budgets"] for h in hosts) + " |",
              "|---|" + "---|" * (len(r["budgets"]) * (1 + len(hosts)))]
    for n in main:
        cells = [cell(r["x1"][f"{n}/{b}/none"]) for b in r["budgets"]]
        cells += [f"{r['false_alerts'][f'{n}/{b}/{h}']:.1f}" for b in r["budgets"] for h in hosts]
        lines.append(f"| {n} | " + " | ".join(cells) + " |")
    lines += ["", "## 1x ablations (budget 2)", "", "| Accumulator | " + " | ".join(r["ablations"]) + " |",
              "|---|" + "---|" * len(r["ablations"])]
    for n in main:
        lines.append(f"| {n} | " + " | ".join(cell(r["x1"][f"{n}/2/{d}"]) for d in r["ablations"]) + " |")
    for sp in r["spreads"]:
        for b in r["budgets"]:
            for d in r["ablations"]:
                title = "all sources" if d == "none" else f"without {d}"
                lines += ["", f"## Sensitivity: budget {b}, {sp} host, {title}", "",
                          "| Accumulator | " + " | ".join(glabel[str(g)] for g in r["gaps_s"]) + " |",
                          "|---|" + "---|" * len(r["gaps_s"])]
                for n in main:
                    lines.append(f"| {n} | " + " | ".join(cell(r["sensitivity"][f"{n}/{b}/{g}/{d}/{sp}"])
                                                          for g in r["gaps_s"]) + " |")
    lines += ["", "## Hybrid budget split sweep (event-only share of the allowed calibration episodes)", "",
              "1x and sensitivity at original gaps, single host, all sources.", "",
              "| Event share | " + " | ".join(f"1x B{b}" for b in r["budgets"]) + " | "
              + " | ".join(f"sens B{b}" for b in r["budgets"]) + " | "
              + " | ".join(f"FA B{b}" for b in r["budgets"]) + " |",
              "|---|" + "---|" * (3 * len(r["budgets"]))]
    for n in sweep:
        cells = [cell(r["x1"][f"{n}/{b}/none"]) for b in r["budgets"]]
        cells += [cell(r["sensitivity"][f"{n}/{b}/original/none/single"]) for b in r["budgets"]]
        cells += [f"{np.mean([r['false_alerts'][f'{n}/{b}/{h}'] for h in hosts]):.1f}" for b in r["budgets"]]
        lines.append(f"| {n.split('@')[1]} | " + " | ".join(cells) + " |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# MAIN ------

def raw_path(name):
    """Return the raw per-seed outcome file (under DATA_DIR: too large for the repository)."""
    return data_dir() / "derived" / f"hybrid_raw_{name}.json.gz"


def save_raw(name, seed_outs):
    """Write every seed's per-unit outcomes and false-alert episode starts, keys joined with '/'."""
    def keyed(d):
        return {"/".join(str(x) for x in k) if isinstance(k, tuple) else str(k): v for k, v in d.items()}
    rows = [{part: keyed(so[part]) for part in ("x1", "sens", "fa", "fa_starts", "fa_days")} for so in seed_outs]
    raw_path(name).parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(raw_path(name), "wt", encoding="utf-8") as f:
        json.dump(rows, f)


def load_raw(name):
    """Return the raw per-seed outcomes written by save_raw."""
    with gzip.open(raw_path(name), "rt", encoding="utf-8") as f:
        return json.load(f)


def main():
    """Run both datasets (or those named on the command line) and write their reports.

    --raw also writes every seed's per-unit outcomes to DATA_DIR/derived for the statistics.
    """
    dcfg = config.load()
    raw = "--raw" in sys.argv
    wanted = [a for a in sys.argv[1:] if not a.startswith("--")] or ["atlasv2", "optc"]
    for name in wanted:
        ds = {"atlasv2": hy.load_atlasv2, "optc": hy.load_optc}[name]()
        su = setup(ds, dcfg)
        sig = pb.sigma_inputs(ds, dcfg)
        seed_outs = []
        for seed in dcfg["layer2_windows"]["seeds"]:
            seed_outs.append(seed_run(ds, su, dcfg, ds.seed_points(seed), sig))
            print(f"{name} seed {seed} done", flush=True)
        r = report(ds, su, seed_outs, dcfg)
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / f"hybrid_{name}.json").write_text(json.dumps(r, indent=1, default=str), encoding="utf-8")
        if raw:
            save_raw(name, seed_outs)
        write_markdown(r, RESULTS_DIR / f"hybrid_{name}.md")
        print(f"{name} written", flush=True)


if __name__ == "__main__":
    main()
