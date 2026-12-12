"""Bootstrap confidence intervals and paired comparisons for the detectors in hybrid_summary.

Input: the raw per-seed outcomes from `hybrid_eval --raw` (DATA_DIR/derived). Per unit, a detector's detection
rate is the share of seeds with an unmasked detection, and its time to detect the mean over those seeds.
ATLASv2 is resampled by attack (s1-s4, m1-m6; h1-mX and h2-mX are one multi-host attack and move together),
OpTC by (scenario, host) unit. False alerts are resampled by host-day. Paired comparisons resample the same
attacks (or host-days) for both detectors; a difference is significant when its 95% interval excludes 0. With
only 5 OpTC units the intervals are wide; an exact sign test over units is reported alongside.
"""

import json
from math import comb

import numpy as np

from device_research.experiments.hybrid_eval import load_raw
from device_research.experiments.hybrid_summary import LABEL, ROWS
from device_research.settings import REPO_ROOT


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "bootstrap.json"
MD_FILE = RESULTS_DIR / "bootstrap.md"
B = 10000
SEED = 2026
LINEAGE = "lineage"
CONDITIONS = {"atlasv2": {"1x": None, "gap 1 h": ("3600", "single"), "gap 6 h": ("21600", "single"),
                          "split, gap 1 h": ("3600", "split")},
              "optc": {"1x": None, "gap 1 h": ("3600", "single"), "gap 24 h": ("86400", "single")}}


# PER-UNIT STATISTICS ------

def unit_stats(raw, name, budget, cond, units):
    """Return (detection rate, mean TTD minutes or nan) per unit over seeds, unmasked detections only."""
    rates, ttds = [], []
    for u in units:
        res = []
        for so in raw:
            key = (f"{name}/{budget}/none/{u}" if cond is None
                   else f"{name}/{budget}/{cond[0]}/none/{cond[1]}/{u}")
            res.append(so["x1" if cond is None else "sens"][key])
        hits = [r for r in res if r["detected"] and not r["masked"]]
        rates.append(len(hits) / len(res))
        ttds.append(np.mean([r["ttd_s"] for r in hits]) / 60 if hits else np.nan)
    return np.array(rates), np.array(ttds)


def clusters(name, units):
    """Return the resampling cluster of each unit: the attack for ATLASv2, the unit itself for OpTC."""
    return [u.split("-", 1)[1] if name == "atlasv2" else u for u in units]


def resample_idx(rng, cl):
    """Return unit indices of one cluster bootstrap resample."""
    ids = sorted(set(cl))
    pick = rng.choice(len(ids), len(ids), replace=True)
    by = {c: [i for i, x in enumerate(cl) if x == c] for c in ids}
    return np.concatenate([by[ids[p]] for p in pick])


def ci(samples):
    """Return the 2.5 and 97.5 percentiles, ignoring nan."""
    s = np.asarray(samples, dtype=float)
    s = s[~np.isnan(s)]
    return [float(np.percentile(s, 2.5)), float(np.percentile(s, 97.5))] if len(s) else [None, None]


def sign_test(a, b):
    """Two-sided exact sign test over units where the rates differ: (wins, losses, p)."""
    w, l_ = int((a > b).sum()), int((a < b).sum())
    n = w + l_
    if n == 0:
        return w, l_, 1.0
    k = min(w, l_)
    p = min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)
    return w, l_, p


# FALSE ALERTS ------

def fa_hostdays(raw, name, budget):
    """Return per host-day (mean episodes over seeds, covered days)."""
    first = raw[0]
    rows = []
    for h, days in first["fa_days"].items():
        for d, span in days.items():
            lo, hi = int(d) * 86400, (int(d) + 1) * 86400
            n = np.mean([sum(lo <= s < hi for s in so["fa_starts"][f"{name}/{budget}/{h}"]) for so in raw])
            rows.append((n, span))
    return np.array(rows)


# MAIN ------

def main():
    """Compute intervals and paired comparisons for both datasets and write JSON and Markdown."""
    rng = np.random.default_rng(SEED)
    report = {"B": B, "datasets": {}}
    for ds in ("atlasv2", "optc"):
        raw = load_raw(ds)
        units = sorted({k.split("/")[-1] for k in raw[0]["x1"]})
        cl = clusters(ds, units)
        budgets = sorted({int(k.split("/")[1]) for k in raw[0]["x1"]})
        idx_draws = [resample_idx(rng, cl) for _ in range(B)]
        out = {"units": units, "clusters": len(set(cl)), "conditions": {}}
        for cname, cond in CONDITIONS[ds].items():
            for b in budgets:
                stats = {n: unit_stats(raw, n, b, cond, units) for n in ROWS}
                fa = {n: fa_hostdays(raw, n, b) for n in ROWS} if cond is None else None
                fa_draws = None
                if fa is not None:
                    nhd = len(fa[ROWS[0]])
                    fa_draws = [rng.integers(0, nhd, nhd) for _ in range(B)]
                cell = {}
                for n in ROWS:
                    rate, ttd = stats[n]
                    det = [rate[i].sum() * len(units) / len(i) for i in idx_draws]
                    med = [np.nanmedian(ttd[i]) if (~np.isnan(ttd[i])).any() else np.nan for i in idx_draws]
                    entry = {"detected": float(rate.sum()), "detected_ci": ci(det),
                             "median_ttd_min": float(np.nanmedian(ttd)) if (~np.isnan(ttd)).any() else None,
                             "median_ttd_ci": ci(med)}
                    if fa is not None:
                        f = fa[n]
                        entry["fa_per_host_week"] = float(f[:, 0].sum() / f[:, 1].sum() * 7)
                        entry["fa_ci"] = ci([f[j, 0].sum() / f[j, 1].sum() * 7 for j in fa_draws])
                    if n != LINEAGE:
                        lr, lt = stats[LINEAGE]
                        diff = [(lr[i].sum() - rate[i].sum()) * len(units) / len(i) for i in idx_draws]
                        both = ~np.isnan(lt) & ~np.isnan(ttd)
                        tdiff = [np.mean(lt[i][both[i]] - ttd[i][both[i]]) if both[i].sum() >= 2 else np.nan
                                 for i in idx_draws]
                        d_ci = ci(diff)
                        w, l_, p = sign_test(lr, rate)
                        entry["vs_lineage"] = {
                            "detected_diff": float(lr.sum() - rate.sum()), "detected_diff_ci": d_ci,
                            "significant": bool(d_ci[0] is not None and (d_ci[0] > 0 or d_ci[1] < 0)),
                            "units_lineage_better": w, "units_lineage_worse": l_, "sign_test_p": p,
                            "ttd_diff_min": float(np.mean(lt[both] - ttd[both])) if both.sum() else None,
                            "ttd_diff_ci": ci(tdiff), "ttd_pairs": int(both.sum())}
                        if fa is not None:
                            fl = fa[LINEAGE]
                            fd = [fl[j, 0].sum() / fl[j, 1].sum() * 7 - fa[n][j, 0].sum() / fa[n][j, 1].sum() * 7
                                  for j in fa_draws]
                            entry["vs_lineage"]["fa_diff"] = entry_fa_diff = float(
                                fl[:, 0].sum() / fl[:, 1].sum() * 7 - entry["fa_per_host_week"])
                            entry["vs_lineage"]["fa_diff_ci"] = ci(fd)
                            del entry_fa_diff
                    cell[n] = entry
                out["conditions"][f"{cname}/B{b}"] = cell
        report["datasets"][ds] = out
        print(f"{ds} done", flush=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


# REPORT ------

def fmt_ci(v, c, d=1):
    """Format a value with its interval."""
    if v is None:
        return "-"
    lo, hi = c
    return f"{v:.{d}f} [{lo:.{d}f}, {hi:.{d}f}]" if lo is not None else f"{v:.{d}f}"


def write_markdown(r):
    """Write per-condition tables: detections, TTD and FA with intervals; lineage minus each detector."""
    lines = ["# Bootstrap intervals and paired comparisons", "",
             f"{r['B']} resamples. Detections: unmasked, rate over 5 seeds summed over units. ATLASv2 resampled by "
             "attack (10 clusters; h1-mX and h2-mX together), OpTC by unit (5). FA resampled by host-day. "
             "Lineage minus detector: positive means lineage detects more (or alerts more); `*` marks a 95% "
             "interval excluding 0. Sign test: units where lineage's rate is higher / lower, exact two-sided p.", ""]
    for ds, d in r["datasets"].items():
        lines += [f"## {ds} ({len(d['units'])} units, {d['clusters']} resampling clusters)", ""]
        for cond, cell in d["conditions"].items():
            has_fa = "fa_per_host_week" in cell[LINEAGE]
            lines += [f"### {cond}", "",
                      "| Detector | Detected | Median TTD min | " + ("FA/host-week | " if has_fa else "")
                      + "Lineage minus detector: detected | Sign test (better/worse, p) | TTD diff min | "
                      + ("FA diff |" if has_fa else ""),
                      "|---|---|---|" + ("---|" if has_fa else "") + "---|---|---|" + ("---|" if has_fa else "")]
            for n, e in cell.items():
                row = [LABEL[n], fmt_ci(e["detected"], e["detected_ci"]),
                       fmt_ci(e["median_ttd_min"], e["median_ttd_ci"], 0)]
                if has_fa:
                    row.append(fmt_ci(e["fa_per_host_week"], e["fa_ci"]))
                v = e.get("vs_lineage")
                if v:
                    row += [fmt_ci(v["detected_diff"], v["detected_diff_ci"]) + (" *" if v["significant"] else ""),
                            f"{v['units_lineage_better']}/{v['units_lineage_worse']}, p={v['sign_test_p']:.3f}",
                            fmt_ci(v["ttd_diff_min"], v["ttd_diff_ci"], 0) + f" (n={v['ttd_pairs']})"]
                    if has_fa:
                        fd = v["fa_diff_ci"]
                        sig = fd[0] is not None and (fd[0] > 0 or fd[1] < 0)
                        row.append(fmt_ci(v["fa_diff"], fd) + (" *" if sig else ""))
                else:
                    row += ["(reference)", "-", "-"] + (["-"] if has_fa else [])
                lines.append("| " + " | ".join(row) + " |")
            lines.append("")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
