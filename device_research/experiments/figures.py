"""Draft paper figures (PNG) and the data behind them (CSV), from the committed results.

(a) unmasked detections vs inter-step gap per detector (ATLASv2 single host, ATLASv2 split, OpTC), budget 2;
(b) unmasked detections vs alert budget at 1x with bootstrap 95% intervals;
(c) masked vs unmasked detections per detector (budget 5, gap 1 h);
(d) one ATLASv2 attack lineage (h1-m1) drawn with per-process and lineage scores (selected variant, seed mean).
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import csv
import json

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from device_research import evidence as ev  # noqa: E402
from device_research import hybrid as hy  # noqa: E402
from device_research.settings import REPO_ROOT  # noqa: E402
from score.device import config  # noqa: E402
from score.device.features import basename  # noqa: E402


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
FIG_DIR = RESULTS_DIR / "figures"
DATA_DIR = FIG_DIR / "data"
DETECTORS = ["none", "v1_600s", "fixed_3600s", "cusum", "rba", "rba_centered", "nodlink", "lineage", "lineage_x"]
LABEL = {"none": "event-only", "v1_600s": "v1 chain", "fixed_3600s": "fixed 1 h", "cusum": "CUSUM",
         "rba": "RBA trailing", "rba_centered": "RBA centred", "nodlink": "NODLINK-style",
         "lineage": "lineage", "lineage_x": "lineage + cross-host"}
GAP_LABEL = {"original": "orig", "60": "1m", "600": "10m", "3600": "1h", "21600": "6h", "86400": "24h"}
LINEAGE_UNIT = "h1-m1"


def unmasked(c):
    """Return detected minus masked for a summary cell."""
    return c["detected"] - (c["masked"] or 0.0)


def write_csv(name, header, rows):
    """Write one figure's data."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(DATA_DIR / name, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


# FIGURES ------

def fig_gap(res):
    """(a) Detections vs gap."""
    panels = [("ATLASv2, single host", "atlasv2", "single"), ("ATLASv2, split hosts", "atlasv2", "split"),
              ("OpTC", "optc", "single")]
    fig, axes = plt.subplots(1, 3, figsize=(13, 3.8))
    rows = []
    for ax, (title, ds, spread) in zip(axes, panels):
        r = res[ds]
        gaps = [str(g) for g in r["gaps_s"]]
        for n in DETECTORS:
            y = [unmasked(r["sensitivity"][f"{n}/2/{g}/none/{spread}"]) for g in gaps]
            # cross-host often equals plain lineage: dashed and hollow so both stay visible
            style = {"ls": "--", "marker": "s", "mfc": "none", "ms": 9} if n == "lineage_x" else {"marker": "o"}
            ax.plot(range(len(gaps)), y, label=LABEL[n], **style)
            rows += [[ds, spread, n, g, v] for g, v in zip(gaps, y)]
        ax.set_xticks(range(len(gaps)), [GAP_LABEL[g] for g in gaps])
        ax.set_xlabel("inter-step gap")
        ax.set_title(f"{title} (of {len(r['units'])})")
    axes[0].set_ylabel("unmasked detections, budget 2/host-week")
    axes[-1].legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig_a_detections_vs_gap.png", dpi=150)
    plt.close(fig)
    write_csv("fig_a_detections_vs_gap.csv", ["dataset", "spread", "detector", "gap_s", "unmasked_detections"], rows)


def fig_budget(boot):
    """(b) Detections vs budget at 1x with bootstrap intervals."""
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.8))
    rows = []
    for ax, ds in zip(axes, ("atlasv2", "optc")):
        d = boot["datasets"][ds]
        budgets = sorted({int(k.split("/B")[1]) for k in d["conditions"] if k.startswith("1x/")})
        for j, n in enumerate([x for x in DETECTORS if x != "lineage_x"]):
            ys, lo, hi = [], [], []
            for b in budgets:
                e = d["conditions"][f"1x/B{b}"][n]
                ys.append(e["detected"])
                lo.append(e["detected"] - e["detected_ci"][0])
                hi.append(e["detected_ci"][1] - e["detected"])
                rows.append([ds, n, b, e["detected"], *e["detected_ci"]])
            x = np.arange(len(budgets)) + (j - 2) * 0.08
            ax.errorbar(x, ys, yerr=[lo, hi], marker="o", capsize=3, label=LABEL[n])
        ax.set_xticks(range(len(budgets)), [str(b) for b in budgets])
        ax.set_xlabel("alert budget (false alerts per host-week)")
        ax.set_title(f"{ds} at 1x (of {len(d['units'])})")
    axes[0].set_ylabel("unmasked detections (95% bootstrap CI)")
    axes[-1].legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig_b_detections_vs_budget.png", dpi=150)
    plt.close(fig)
    write_csv("fig_b_detections_vs_budget.csv", ["dataset", "detector", "budget", "unmasked", "ci_low", "ci_high"],
              rows)


def fig_masked(res):
    """(c) Masked vs unmasked detections at budget 5, gap 1 h."""
    panels = [("ATLASv2 single", "atlasv2", "single"), ("ATLASv2 split", "atlasv2", "split"), ("OpTC", "optc", "single")]
    fig, axes = plt.subplots(1, 3, figsize=(13, 3.8), sharey=False)
    rows = []
    for ax, (title, ds, spread) in zip(axes, panels):
        r = res[ds]
        un, ma = [], []
        for n in DETECTORS:
            c = r["sensitivity"][f"{n}/5/3600/none/{spread}"]
            un.append(unmasked(c))
            ma.append(c["masked"] or 0.0)
            rows.append([ds, spread, n, unmasked(c), c["masked"] or 0.0])
        x = np.arange(len(DETECTORS))
        ax.bar(x, un, label="unmasked")
        ax.bar(x, ma, bottom=un, label="masked (benign alert already open)", color="lightgray", hatch="//")
        ax.set_xticks(x, [LABEL[n] for n in DETECTORS], rotation=35, ha="right", fontsize=8)
        ax.set_ylim(0, len(r["units"]))
        ax.set_title(f"{title}, budget 5, gap 1 h (of {len(r['units'])})")
    axes[0].set_ylabel("detections")
    axes[0].legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig_c_masked_vs_unmasked.png", dpi=150)
    plt.close(fig)
    write_csv("fig_c_masked_vs_unmasked.csv", ["dataset", "spread", "detector", "unmasked", "masked"], rows)


def fig_lineage(dcfg):
    """(d) The h1-m1 attack lineage with fused evidence and lineage score per process (seed mean)."""
    ds = hy.load_atlasv2()
    sel = json.loads((RESULTS_DIR / "lineage_selection.json").read_text(encoding="utf-8"))["datasets"]["atlasv2"]
    spec = (sel["selected"]["variant"], sel["selected"]["m"])
    par = hy.local_parents(ds, hy.raw_parents(ds), dcfg["lineage"]["os_roots"])
    ccfg = dcfg["calibrated"]
    urows = ds.units[LINEAGE_UNIT]
    cap_rows = ds.x1_rows[LINEAGE_UNIT]
    mask = np.zeros(len(ds.procs), bool)
    mask[cap_rows] = True
    fused, lin, thr = [], [], []
    oof = np.isin(ds.procs["day"].to_numpy(), ds.days)
    oof_hw = ev.host_weeks(ds.procs, oof, 7)
    for seed in dcfg["layer2_windows"]["seeds"]:
        pts = ds.seed_points(seed)
        full = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"])
        P = np.column_stack([pts[s] for s in ev.SOURCES])
        fused.append(full)
        lin.append(hy.lineage_scores(spec, full, P, [par], hy.groups(ds, mask, cross=False)))
        s_oof = hy.lineage_scores(spec, full, P, [par], hy.groups(ds, oof, cross=False))
        thr.append(ev.budget_thresholds(ds.procs, s_oof, oof, [2, 5], oof_hw, ccfg["alert_cooldown_s"]))
    fused, lin = np.mean(fused, axis=0), np.mean(lin, axis=0)
    thr2 = float(np.mean([x[2][0] for x in thr]))
    thr5 = float(np.mean([x[5][0] for x in thr]))
    # attack processes that are linked into a chain of length > 1, plus their lineage ancestors
    lab = set(urows)
    nodes = set()
    for r in urows:
        if par[r] >= 0 or any(par[c] == r for c in urows):
            x = r
            while x >= 0:
                nodes.add(x)
                x = par[x]
    nodes = sorted(nodes, key=lambda r: ds.procs["t"].iloc[r])
    depth = {}
    for r in nodes:
        depth[r] = depth.get(par[r], -1) + 1 if par[r] in nodes else 0
    layers = {}
    for r in nodes:
        layers.setdefault(depth[r], []).append(r)
    pos = {r: (i - (len(rs) - 1) / 2, -d) for d, rs in layers.items() for i, r in enumerate(rs)}
    fig, ax = plt.subplots(figsize=(10, 1.6 + 1.3 * len(layers)))
    rows = []
    for r in nodes:
        if par[r] in pos:
            (x0, y0), (x1, y1) = pos[par[r]], pos[r]
            ax.plot([x0, x1], [y0, y1], color="gray", lw=1, zorder=1)
    vmax = max(thr2, lin[nodes].max())
    # the first process (in time) whose lineage score reaches the budget-5 threshold: where that alert fires
    fires = next((r for r in nodes if lin[r] >= thr5), None)
    for r in nodes:
        x, y = pos[r]
        img = basename(ds.procs["image"].iloc[r]).lower()
        color = plt.cm.Reds(min(lin[r] / vmax, 1.0))
        ax.scatter([x], [y], s=900, color=color, edgecolor="k" if r in lab else "gray", zorder=2)
        ax.annotate(f"{img}\nown {fused[r]:.0f} | lineage {lin[r]:.0f}", (x, y), xytext=(28, 0),
                    textcoords="offset points", ha="left", va="center", fontsize=7)
        rows.append([r, img, ds.procs["t"].iloc[r], par[r] if par[r] in pos else -1, r in lab, fused[r], lin[r],
                     r == fires])
    if fires is not None:
        x, y = pos[fires]
        ax.scatter([x], [y], s=1700, facecolors="none", edgecolors="tab:blue", linewidths=2.5, zorder=3)
        ax.annotate(f"B5 alert fires\n(lineage {lin[fires]:.0f} >= {thr5:.0f})", (x, y), xytext=(-24, 0),
                    textcoords="offset points", ha="right", va="center", fontsize=8, color="tab:blue",
                    fontweight="bold")
    ax.set_title(f"ATLASv2 {LINEAGE_UNIT}: {sel['selected']['name']} lineage (seed mean); thresholds B2 {thr2:.0f}, "
                 f"B5 {thr5:.0f}. Black edge = labeled attack process; blue ring = where the B5 alert fires.",
                 fontsize=9)
    ax.axis("off")
    ax.margins(0.3, 0.3)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig_d_attack_lineage.png", dpi=150)
    plt.close(fig)
    write_csv("fig_d_attack_lineage.csv", ["row", "image", "t", "parent_row", "labeled_attack", "own_fused",
                                           "lineage_score", "b5_alert_fires"], rows)


# MAIN ------

def fig_fragmentation():
    """(e) Unmasked detections against the number of disconnected lineage pieces k, budgets 1, 2, 5."""
    path = RESULTS_DIR / "fragmentation.json"
    if not path.exists():
        return
    res = json.loads(path.read_text(encoding="utf-8"))
    names = [n for n in DETECTORS if n != "lineage_x"] + ["hybrid"]
    label = dict(LABEL, hybrid="hybrid")
    fig, axes = plt.subplots(len(res), 3, figsize=(13, 3.6 * len(res)), squeeze=False)
    rows = []
    for i, (ds, r) in enumerate(res.items()):
        ks = list(range(1, r["kmax"] + 1))
        for j, b in enumerate(r["budgets"]):
            ax = axes[i][j]
            for n in names:
                y = [r["detected"][f"{n}/{b}/{k}"] for k in ks]
                style = {"marker": "o", "lw": 2} if n in ("lineage", "hybrid") else {"marker": ".", "lw": 1, "alpha": 0.8}
                ax.plot(ks, y, label=label[n], **style)
                rows += [[ds, n, b, k, v] for k, v in zip(ks, y)]
            ax.set_ylim(0, len(r["units"]))
            ax.set_xticks(ks)
            ax.set_xlabel("lineage pieces k")
            ax.set_title(f"{ds}, budget {b} (of {len(r['units'])})")
        axes[i][0].set_ylabel("unmasked detections")
    axes[0][-1].legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig_e_fragmentation.png", dpi=150)
    plt.close(fig)
    write_csv("fig_e_fragmentation.csv", ["dataset", "detector", "budget", "k", "unmasked_detections"], rows)


def main():
    """Draw all figures."""
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    res = {n: json.loads((RESULTS_DIR / f"hybrid_{n}.json").read_text(encoding="utf-8")) for n in ("atlasv2", "optc")}
    boot = json.loads((RESULTS_DIR / "bootstrap.json").read_text(encoding="utf-8"))
    fig_gap(res)
    fig_budget(boot)
    fig_masked(res)
    fig_lineage(config.load())
    fig_fragmentation()
    print("figures written to", FIG_DIR)


if __name__ == "__main__":
    main()
