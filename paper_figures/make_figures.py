# Paper figures for the AsiaCCS 2027 submission, drawn from the frozen results in device_research/results.
# Usage: python3 make_figures.py <repo results dir> <output dir>

import csv
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("pdf")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.lines import Line2D

RES = Path(sys.argv[1])
OUT = Path(sys.argv[2])
OUT.mkdir(parents=True, exist_ok=True)

# STYLE ------

plt.rcParams.update({
    "text.usetex": True,
    "text.latex.preamble": r"\usepackage{libertine}\usepackage[libertine]{newtxmath}",
    "font.family": "serif",
    "font.size": 7.5,
    "axes.titlesize": 7.5,
    "axes.labelsize": 7.5,
    "xtick.labelsize": 6.8,
    "ytick.labelsize": 6.8,
    "legend.fontsize": 6.8,
    "axes.linewidth": 0.5,
    "xtick.major.width": 0.5,
    "ytick.major.width": 0.5,
    "xtick.major.size": 2.0,
    "ytick.major.size": 2.0,
    "axes.edgecolor": "#666666",
    "axes.labelcolor": "#191919",
    "xtick.color": "#444444",
    "ytick.color": "#444444",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "grid.color": "#e6e6e6",
    "grid.linewidth": 0.5,
    "pdf.fonttype": 42,
})

COL_W = 3.33
TEXT_W = 7.0
INK = "#191919"
INK2 = "#666666"

# One identity per detector, the same in every figure. The three hues pass the all-pairs CVD check;
# the remaining detectors are neutrals told apart by marker.
STYLE = {
    "lineage":     dict(color="#257de0", marker="o", lw=1.5, ms=3.6, label="lineage (selected)", z=6),
    "lineage_x":   dict(color="#257de0", marker="o", lw=1.0, ms=3.0, label="lineage + cross-host", z=5, ls=(0, (3, 1.5)), mfc="white"),
    "hybrid":      dict(color="#f47230", marker="s", lw=1.5, ms=4.6, label="hybrid", z=4.5, mfc="white"),
    "none":        dict(color="#00b894", marker="D", lw=1.3, ms=3.0, label="event-only", z=5.5),
    "rba":         dict(color=INK, marker="^", lw=1.1, ms=3.4, label="RBA, trailing", z=4),
    "fixed_3600s": dict(color="#8a8a8a", marker="v", lw=0.9, ms=3.2, label="fixed 1 h", z=3),
    "cusum":       dict(color="#8a8a8a", marker="x", lw=0.9, ms=3.4, label="CUSUM", z=3),
    "nodlink":     dict(color="#b3b3b3", marker="P", lw=0.9, ms=3.2, label="NODLINK-style", z=3),
    "v1_600s":     dict(color="#b3b3b3", marker="<", lw=0.9, ms=3.2, label="decay chain (600 s)", z=3),
}


def plot_series(ax, x, y, key, **extra):
    s = STYLE[key]
    ax.plot(x, y, color=s["color"], marker=s["marker"], lw=s["lw"], ms=s["ms"], zorder=s["z"],
            ls=s.get("ls", "-"), mfc=s.get("mfc", s["color"]), mec=s["color"], mew=0.8, clip_on=False, **extra)


def handle(key):
    s = STYLE[key]
    return Line2D([0], [0], color=s["color"], marker=s["marker"], lw=s["lw"], ms=s["ms"], ls=s.get("ls", "-"),
                  mfc=s.get("mfc", s["color"]), mec=s["color"], mew=0.8, label=s["label"])


def save(fig, name):
    fig.savefig(OUT / name, bbox_inches="tight", pad_inches=0.01)
    plt.close(fig)
    print("wrote", name)


# DATA ------

hy = {ds: json.loads((RES / f"hybrid_{ds}.json").read_text()) for ds in ("atlasv2", "optc")}
boot = json.loads((RES / "bootstrap.json").read_text())


def unmasked(cell):
    return cell["detected"] - cell["masked"]


# FIGURE: CONCEPT ------

def fig_concept():
    rng = np.random.default_rng(3)
    T = 14.0
    tb = np.sort(rng.uniform(0, T, 420))
    eb = np.where(rng.random(len(tb)) < 0.04, rng.uniform(6, 22, len(tb)), 0.0)
    steps_t = np.array([1.2, 6.6, 12.0])
    steps_e = np.array([45.0, 48.0, 47.0])
    thr = 100.0

    grid = np.linspace(0, T, 3000)
    all_t = np.concatenate([tb, steps_t])
    all_e = np.concatenate([eb, steps_e])
    win = np.array([all_e[(all_t > g - 1.0) & (all_t <= g)].sum() for g in grid])

    fig, (a1, a2) = plt.subplots(2, 1, figsize=(COL_W, 2.05), sharex=True,
                                 gridspec_kw=dict(height_ratios=[0.95, 2.2], hspace=0.06))
    # host stream
    a1.vlines(tb, 0.25, 0.55, color="#c8c8c8", lw=0.4)
    a1.scatter(steps_t, [0.4] * 3, s=22, color=STYLE["lineage"]["color"], zorder=4, edgecolor="white", lw=0.6)
    for i, (x0, x1) in enumerate(zip(steps_t[:-1], steps_t[1:])):
        xs = np.linspace(x0, x1, 50)
        ys = 0.62 + 0.33 * np.sin(np.pi * (xs - x0) / (x1 - x0))
        a1.plot(xs, ys, color=STYLE["lineage"]["color"], lw=0.8)
        a1.annotate("", xy=(x1, 0.6), xytext=(xs[-3], ys[-3]),
                    arrowprops=dict(arrowstyle="-|>", color=STYLE["lineage"]["color"], lw=0.8, mutation_scale=6))
    for i, x in enumerate(steps_t):
        a1.text(x, 0.02, rf"step {i + 1}", ha="center", va="bottom", fontsize=6.3, color=INK)
    a1.text(T, 1.4, r"lineage links", ha="right", va="top", fontsize=6.3,
            color=STYLE["lineage"]["color"])
    a1.text(0.0, 1.4, r"process starts: benign (gray), attack (blue)", ha="left", va="top",
            fontsize=6.3, color=INK2)
    a1.set_ylim(0, 1.4)
    a1.axis("off")

    # scores
    a2.plot(grid, win, color=STYLE["fixed_3600s"]["color"], lw=0.9, label="time-scoped: 1 h window sum")
    lin_t = np.concatenate([steps_t, [T]])
    lin_v = np.cumsum(steps_e)
    a2.step(lin_t, np.concatenate([lin_v, [lin_v[-1]]]), where="post", color=STYLE["lineage"]["color"], lw=1.5,
            label="lineage-scoped: sum along ancestry")
    a2.plot(steps_t, lin_v, "o", color=STYLE["lineage"]["color"], ms=3.2, zorder=5)
    a2.axhline(thr, color=INK, lw=0.7, ls=(0, (4, 2)))
    a2.text(11.85, thr + 4, r"alert threshold at budget $B$", fontsize=6.3, va="bottom", ha="right", color=INK)
    a2.annotate(r"alert", xy=(steps_t[2], lin_v[2]), xytext=(steps_t[2] - 2.3, lin_v[2] + 6),
                fontsize=6.3, color=STYLE["lineage"]["color"],
                arrowprops=dict(arrowstyle="-", color=STYLE["lineage"]["color"], lw=0.6))
    drop = steps_t[0] + 1.0
    a2.annotate(r"step 1 ages out", xy=(drop + 0.08, 36), xytext=(2.75, 82), fontsize=6.3, va="center",
                color=INK2, arrowprops=dict(arrowstyle="-", color=INK2, lw=0.6, relpos=(0.0, 0.5)))
    a2.set_ylim(0, 192)
    a2.set_xlim(0, T)
    a2.set_yticks([])
    a2.set_ylabel("score", labelpad=2)
    a2.set_xticks([0, 2, 4, 6, 8, 10, 12, 14])
    a2.set_xticklabels([rf"{h}\,h" for h in [0, 2, 4, 6, 8, 10, 12, 14]])
    a2.legend(loc="upper left", frameon=False, bbox_to_anchor=(0.0, 1.02), handlelength=1.6, borderaxespad=0.2)
    save(fig, "fig_concept.pdf")


# FIGURE: GAP SWEEP ------

GAP_LABEL = {"original": "rec.", 60: "1 m", 600: "10 m", 3600: "1 h", 21600: "6 h", 86400: "24 h"}
GAP_KEYS = ["none", "v1_600s", "fixed_3600s", "cusum", "nodlink", "rba", "lineage", "hybrid"]


def gap_series(ds, det, budget, spread):
    d = hy[ds]
    out = []
    for g in d["gaps_s"]:
        cell = d["sensitivity"][f"{det}/{budget}/{g}/none/{spread}"]
        out.append(unmasked(cell))
    return [GAP_LABEL[g] for g in d["gaps_s"]], out


def check_against_csv():
    rows = list(csv.DictReader(open(RES / "figures" / "data" / "fig_a_detections_vs_gap.csv")))
    bad = 0
    for r in rows:
        ds, sp, det, g = r["dataset"], r["spread"], r["detector"], r["gap_s"]
        g = g if g == "original" else int(g)
        key = f"{det}/2/{g}/none/{sp}"
        if key not in hy[ds]["sensitivity"]:
            continue
        mine = unmasked(hy[ds]["sensitivity"][key])
        if abs(mine - float(r["unmasked_detections"])) > 1e-9:
            bad += 1
            print("MISMATCH", key, mine, r["unmasked_detections"])
    print("gap sweep check against fig_a csv:", len(rows), "rows,", bad, "mismatches")


def fig_gap():
    panels = [("atlasv2", "single", r"ATLASv2, one host", 16),
              ("atlasv2", "split", r"ATLASv2, steps split across h1 and h2", 16),
              ("optc", "single", r"OpTC, one host", 15)]
    fig, axes = plt.subplots(2, 3, figsize=(TEXT_W, 2.95), gridspec_kw=dict(hspace=0.3, wspace=0.16))
    for r, budget in enumerate([2, 5]):
        for c, (ds, sp, title, n) in enumerate(panels):
            ax = axes[r, c]
            keys = GAP_KEYS + (["lineage_x"] if sp == "split" else [])
            for k in keys:
                xl, y = gap_series(ds, k, budget, sp)
                plot_series(ax, np.arange(len(xl)), y, k)
            ax.set_xticks(np.arange(len(xl)))
            ax.set_xticklabels(xl)
            ax.set_ylim(-0.3, 11.2 if ds == "atlasv2" else 9.2)
            ax.set_yticks([0, 2, 4, 6, 8, 10] if ds == "atlasv2" else [0, 2, 4, 6, 8])
            ax.grid(axis="y")
            ax.set_axisbelow(True)
            if r == 0:
                ax.set_title(title, loc="left", pad=3)
            if c == 0:
                ax.set_ylabel(rf"detected, budget {budget}")
            if r == 1 and c == 1:
                ax.set_xlabel("gap between consecutive attack steps (rec. = as recorded)", labelpad=2)
    order = ["lineage", "lineage_x", "hybrid", "none", "rba", "fixed_3600s", "cusum", "nodlink", "v1_600s"]
    fig.legend(handles=[handle(k) for k in order], loc="upper center", ncol=5, frameon=False,
               bbox_to_anchor=(0.5, 1.085), handlelength=1.8, columnspacing=1.2, handletextpad=0.4)
    save(fig, "fig_gap.pdf")


# FIGURE: TRANSFER (dot plot with bootstrap intervals) ------

DOT_ROWS = [("lineage", "lineage (selected)"), ("hybrid", "hybrid"), ("none", "event-only"),
            ("v1_600s", "decay chain (600 s)"), ("rba", "RBA, trailing"), ("rba_centered", "RBA, centred"),
            ("nodlink", "NODLINK-style"), ("fixed_3600s", "fixed 1 h"), ("cusum", "CUSUM")]


def fig_transfer():
    fig, axes = plt.subplots(1, 2, figsize=(COL_W, 2.15), sharey=True, gridspec_kw=dict(wspace=0.1))
    ys = np.arange(len(DOT_ROWS))[::-1]
    for ax, budget in zip(axes, [2, 5]):
        for ds, mk, fc, off in [("atlasv2", "o", INK, 0.17), ("optc", "s", "white", -0.17)]:
            n = len(boot["datasets"][ds]["units"])
            cond = boot["datasets"][ds]["conditions"][f"1x/B{budget}"]
            for y, (k, _) in zip(ys, DOT_ROWS):
                c = cond[k]
                lo, hi = c["detected_ci"]
                ax.plot([lo / n, hi / n], [y + off] * 2, color=INK2, lw=0.7, zorder=2, solid_capstyle="butt")
                ax.plot(c["detected"] / n, y + off, mk, ms=3.6, mfc=fc, mec=INK, mew=0.8, zorder=3)
        ax.set_xlim(-0.02, 1.0)
        ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
        ax.set_xticklabels(["0", ".25", ".5", ".75", "1"])
        ax.grid(axis="x")
        ax.set_axisbelow(True)
        ax.set_title(rf"budget {budget}", pad=3)
        for y, (k, _) in zip(ys, DOT_ROWS):
            if k in ("lineage", "hybrid", "none"):
                ax.axhspan(y - 0.45, y + 0.45, color="#f2f2f2", zorder=0, lw=0)
    axes[0].set_yticks(ys)
    axes[0].set_yticklabels([lab for _, lab in DOT_ROWS])
    axes[0].tick_params(axis="y", length=0)
    axes[1].tick_params(axis="y", length=0)
    fig.text(0.56, -0.02, r"share of attack units detected (unmasked, 1$\times$)", ha="center", va="top")
    leg = [Line2D([0], [0], marker="o", ls="none", ms=3.6, mfc=INK, mec=INK, label="ATLASv2 (16 units)"),
           Line2D([0], [0], marker="s", ls="none", ms=3.6, mfc="white", mec=INK, label="OpTC (15 units)"),
           Line2D([0], [0], color=INK2, lw=0.7, label="95\\% bootstrap interval")]
    fig.legend(handles=leg, loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(0.56, 1.09),
               handletextpad=0.3, columnspacing=0.8)
    save(fig, "fig_transfer.pdf")


# FIGURE: FRAGMENTATION ------

def frag_series(ds, det, budget):
    rows = [r for r in csv.DictReader(open(RES / "figures" / "data" / "fig_e_fragmentation.csv"))
            if r["dataset"] == ds and r["detector"] == det and int(r["budget"]) == budget]
    rows.sort(key=lambda r: int(r["k"]))
    return [int(r["k"]) for r in rows], [float(r["unmasked_detections"]) for r in rows]


def fig_fragment():
    panels = [("atlasv2", 2, r"ATLASv2, budget 2"), ("atlasv2", 5, r"ATLASv2, budget 5"),
              ("optc", 5, r"OpTC, budget 5")]
    keys = ["none", "v1_600s", "fixed_3600s", "cusum", "nodlink", "rba", "lineage", "hybrid"]
    fig, axes = plt.subplots(1, 3, figsize=(TEXT_W, 1.55), gridspec_kw=dict(wspace=0.16,
                                                                          width_ratios=[1, 1, 0.55]))
    for ax, (ds, b, title) in zip(axes, panels):
        for k in keys:
            x, y = frag_series(ds, k, b)
            plot_series(ax, x, y, k)
        ax.set_xticks(x)
        ax.set_ylim(-0.3, 11.2 if ds == "atlasv2" else 9.2)
        ax.set_yticks([0, 2, 4, 6, 8, 10] if ds == "atlasv2" else [0, 2, 4, 6, 8])
        ax.grid(axis="y")
        ax.set_axisbelow(True)
        ax.set_title(title, loc="left", pad=3)
        ax.set_xlabel(r"lineage pieces $k$", labelpad=1)
    axes[0].set_ylabel("unmasked detections")
    order = ["lineage", "hybrid", "none", "rba", "fixed_3600s", "cusum", "nodlink", "v1_600s"]
    fig.legend(handles=[handle(k) for k in order], loc="upper center", ncol=8, frameon=False,
               bbox_to_anchor=(0.5, 1.13), handlelength=1.8, columnspacing=0.9, handletextpad=0.4)
    save(fig, "fig_fragment.pdf")


# FIGURE: ONE ATTACK LINEAGE ------

def fig_lineage_example():
    rows = list(csv.DictReader(open(RES / "figures" / "data" / "fig_d_attack_lineage.csv")))
    by = {r["row"]: r for r in rows}
    # layout by hand: (x, y) per row, roots at the top
    pos = {"29214": (0.66, 3), "29216": (0.0, 2), "29652": (1.32, 2), "29673": (1.32, 1), "29676": (1.32, 0),
           "29677": (1.32, -1), "29225": (2.8, 3), "29227": (2.8, 2)}
    thr_lin, thr_evt = 101.6, 66.6
    fig, ax = plt.subplots(figsize=(COL_W, 1.85))
    for k, r in by.items():
        p = r["parent_row"]
        if p in pos:
            (x0, y0), (x1, y1) = pos[p], pos[k]
            ax.plot([x0, x1], [y0 - 0.18, y1 + 0.18], color="#9c9c9c", lw=0.7, zorder=1)
    cmap = plt.get_cmap("Blues")
    for k, r in by.items():
        x, y = pos[k]
        own, lin = float(r["own_fused"]), float(r["lineage_score"])
        fires = r["b5_alert_fires"] == "True"
        face = cmap(0.12 + 0.75 * min(lin / 140.0, 1.0))
        ax.scatter([x], [y], s=60, color=face, edgecolor=INK if fires else "#555555", lw=1.4 if fires else 0.6,
                   zorder=3)
        name = r["image"].replace(".exe", "")
        txt = rf"\textbf{{{name}}}" + "\n" + rf"own {own:.0f} \,$\vert$\, lineage {lin:.0f}"
        ax.text(x + 0.13, y, txt, va="center", ha="left", fontsize=6.0, color=INK, linespacing=1.0)
    note = (rf"budget-5 thresholds:" + "\n" + rf"event-only ${thr_evt}$" + "\n" + rf"lineage ${thr_lin}$" + "\n\n"
            + rf"no process reaches ${thr_evt}$" + "\n" + r"alone; the second payload" + "\n"
            + rf"alerts at lineage $134$")
    ax.text(2.84, -0.2, note, fontsize=6.0, color=INK2, va="center", ha="left", linespacing=1.05)
    ax.set_xlim(-0.1, 4.08)
    ax.set_ylim(-1.45, 3.4)
    ax.axis("off")
    save(fig, "fig_lineage_example.pdf")


if __name__ == "__main__":
    check_against_csv()
    fig_concept()
    fig_gap()
    fig_transfer()
    fig_fragment()
    fig_lineage_example()


# FIGURE: MASKING ------

MASK_ROWS = [("none", "event-only"), ("v1_600s", "decay chain (600 s)"), ("fixed_3600s", "fixed 1 h"),
             ("cusum", "CUSUM"), ("nodlink", "NODLINK-style"), ("rba", "RBA, trailing"),
             ("rba_centered", "RBA, centred"), ("lineage", "lineage (selected)"), ("hybrid", "hybrid")]


def fig_masking():
    panels = [("atlasv2", "single", "ATLASv2, one host", 16), ("atlasv2", "split", "ATLASv2, split", 16),
              ("optc", "single", "OpTC", 15)]
    fig, axes = plt.subplots(1, 3, figsize=(COL_W, 1.95), sharey=True, gridspec_kw=dict(wspace=0.12))
    ys = np.arange(len(MASK_ROWS))[::-1]
    for ax, (ds, sp, title, n) in zip(axes, panels):
        for y, (k, _) in zip(ys, MASK_ROWS):
            c = hy[ds]["sensitivity"][f"{k}/5/3600/none/{sp}"]
            um, m = c["detected"] - c["masked"], c["masked"]
            ax.barh(y, um, height=0.62, color=INK, lw=0)
            ax.barh(y, m, left=um, height=0.62, color="#d9d9d9", hatch="//////", edgecolor="#8a8a8a", lw=0)
        ax.set_xlim(0, n)
        ax.set_xticks([0, 5, 10, 15] if n == 15 else [0, 4, 8, 12, 16])
        ax.grid(axis="x")
        ax.set_axisbelow(True)
        ax.set_title(title, pad=3)
        ax.tick_params(axis="y", length=0)
    axes[0].set_yticks(ys)
    axes[0].set_yticklabels([lab for _, lab in MASK_ROWS])
    plt.rcParams["hatch.linewidth"] = 0.4
    fig.text(0.6, -0.03, "attack units detected, budget 5, 1 h gaps", ha="center", va="top")
    leg = [matplotlib.patches.Patch(color=INK, label="new alert (unmasked)"),
           matplotlib.patches.Patch(facecolor="#d9d9d9", hatch="//////", edgecolor="#8a8a8a",
                                    label="inside a benign episode (masked)")]
    fig.legend(handles=leg, loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.6, 1.1),
               handlelength=1.4, columnspacing=1.0)
    save(fig, "fig_masking.pdf")


if __name__ == "__main__":
    import matplotlib.patches  # noqa: F401
    fig_masking()
