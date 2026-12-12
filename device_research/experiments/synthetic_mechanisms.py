"""SYNTHETIC mechanism checks for lineage-scoped accumulation (no dataset; controlled process trees).

Each check builds a small process tree with known ground truth, runs the real scoring code (score.device) on it,
asserts the expected property and draws one figure:
(a) the lineage score of an attack chain does not depend on the delay between its steps; window and decay
    accumulators do;
(b) benign processes outside the attack chain never raise the chain's lineage score; a host window does;
(c) OS roots stop a long-lived, once-suspicious session host from passing its score to every descendant;
(d) a benign burst opens a window-accumulator alert that masks a later attack; lineage raises a new alert.
Nothing here is evidence about real attacks: it only shows the mechanisms the real results rely on.
"""

import json

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from device_research.settings import REPO_ROOT  # noqa: E402
from score.device import accumulators, alerts, lineage  # noqa: E402


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
FIG_DIR = RESULTS_DIR / "figures"
JSON_FILE = RESULTS_DIR / "synthetic_mechanisms.json"
MD_FILE = RESULTS_DIR / "synthetic_mechanisms.md"
SEED = 7
COOLDOWN_S = 600
# Attack chain: 5 processes, each a child of the previous, each with these points per source (sigma, novelty, AE)
CHAIN_POINTS = np.array([[0, 20, 15], [20, 0, 10], [0, 15, 15], [15, 0, 10], [0, 20, 15]], dtype=float)
GAPS_S = [60, 600, 3600, 21600, 86400]


# HELPERS ------

def fused(points):
    """Additive fusion capped at 100, as in the experiments."""
    return np.minimum(points.sum(axis=1), 100.0)


def benign_stream(rng, hours, rate_per_min, root_pos=0):
    """Return (times, points) of benign processes that are children of one root: mostly zero evidence."""
    n = rng.poisson(rate_per_min * 60 * hours)
    t = np.sort(rng.uniform(0, hours * 3600, n))
    pts = np.zeros((n, 3))
    noisy = rng.random(n) < 0.05
    pts[noisy] = rng.uniform(0, 12, (noisy.sum(), 3))
    return t, pts


def scores(name, t, e, pts, parent):
    """Return one accumulator's scores on a time-ordered stream."""
    if name == "lineage path":
        return lineage.variant_scores("path", e, pts, [parent])
    if name == "lineage sources":
        return lineage.variant_scores("sources", e, pts, [parent])
    if name == "fixed 1 h":
        return accumulators.fixed_window(t, e, 3600)
    if name == "decay 1 h":
        return accumulators.decayed(t, e, 3600)
    if name == "cusum":
        return accumulators.cusum(e, 5.0)
    raise ValueError(name)


def merge(bg_t, bg_pts, at_t, at_pts):
    """Return a merged stream: times, points, parents (attack chain linked, benign under root 0), attack mask."""
    t = np.concatenate([[0.0], bg_t, at_t])
    pts = np.vstack([np.zeros((1, 3)), bg_pts, at_pts])
    is_att = np.concatenate([[False], np.zeros(len(bg_t), bool), np.ones(len(at_t), bool)])
    order = np.argsort(t, kind="stable")
    rank = np.empty(len(order), int)
    rank[order] = np.arange(len(order))
    att_rows = np.flatnonzero(is_att)
    parent = np.full(len(t), -1)
    # benign processes start their own lineages (their parent, the session host, is a root);
    # each attack process is a child of the previous one
    for k in range(1, len(att_rows)):
        parent[att_rows[k]] = att_rows[k - 1]
    parent = np.where(parent >= 0, rank[np.maximum(parent, 0)], -1)[order]
    return t[order], pts[order], parent, is_att[order]


NAMES = ["lineage path", "lineage sources", "fixed 1 h", "decay 1 h", "cusum"]


# CHECKS ------

def check_delay(rng):
    """(a) Score at the attack's last process for each inter-step gap, with a benign background."""
    out = {n: [] for n in NAMES}
    for gap in GAPS_S:
        span_h = (gap * 4) / 3600 + 2
        bg_t, bg_pts = benign_stream(rng, span_h, 1.0)
        at_t = 1800 + gap * np.arange(len(CHAIN_POINTS))
        t, pts, parent, is_att = merge(bg_t, bg_pts, at_t, CHAIN_POINTS)
        e = fused(pts)
        last = np.flatnonzero(is_att)[-1]
        for n in NAMES:
            out[n].append(float(scores(n, t, e, pts, parent)[last]))
    for n in ("lineage path", "lineage sources"):
        assert len(set(np.round(out[n], 9))) == 1, f"{n} depends on the gap"
    assert out["fixed 1 h"][0] > out["fixed 1 h"][-1], "fixed window should forget slow attacks"
    fig, ax = plt.subplots(figsize=(6, 3.6))
    for n in NAMES:
        ax.plot([g / 60 for g in GAPS_S], out[n], marker="o", label=n)
    ax.set_xscale("log")
    ax.set_xlabel("inter-step gap (minutes, log)")
    ax.set_ylabel("score at the last attack process")
    ax.set_title("SYNTHETIC (a): delay invariance")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "synthetic_a_delay.png", dpi=150)
    plt.close(fig)
    return {"gaps_s": GAPS_S, "score_at_last_step": out}


def check_isolation(rng):
    """(b) Attack chain score with benign background of rising intensity and evidence."""
    rates = [0.0, 0.5, 2.0, 8.0]
    at_t = 1800 + 600 * np.arange(len(CHAIN_POINTS))
    out = {n: [] for n in ("lineage path", "lineage sources", "fixed 1 h")}
    for r in rates:
        bg_t, bg_pts = benign_stream(rng, 3, r)
        bg_pts = bg_pts * 3  # loud benign activity
        t, pts, parent, is_att = merge(bg_t, bg_pts, at_t, CHAIN_POINTS)
        e = fused(pts)
        rows = np.flatnonzero(is_att)
        for n in out:
            out[n].append([float(x) for x in scores(n, t, e, pts, parent)[rows]])
    for n in ("lineage path", "lineage sources"):
        assert all(v == out[n][0] for v in out[n]), f"benign activity changed the {n} score of the chain"
    assert out["fixed 1 h"][-1][-1] > out["fixed 1 h"][0][-1], "a host window should absorb benign activity"
    fig, ax = plt.subplots(figsize=(6, 3.6))
    for n in out:
        ax.plot(rates, [v[-1] for v in out[n]], marker="o", label=n)
    ax.set_xlabel("benign processes per minute (outside the chain)")
    ax.set_ylabel("score at the last attack process")
    ax.set_title("SYNTHETIC (b): benign activity outside the chain")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "synthetic_b_isolation.png", dpi=150)
    plt.close(fig)
    return {"benign_rate_per_min": rates, "chain_scores": out}


def check_roots(rng):
    """(c) A session host scores once (benign but rare); count its descendants above a threshold."""
    threshold = 60.0
    sizes = [10, 100, 1000, 5000]
    out = {"no roots": [], "OS roots": []}
    for size in sizes:
        # explorer.exe (row 0) gets 60 points once; each child gets 0-10; grandchildren link to children
        e = np.concatenate([[60.0], rng.uniform(0, 10, size)])
        parent = np.concatenate([[-1], np.zeros(size, int)])
        # half the children spawn one grandchild each, linked to their parent
        kids = np.flatnonzero(parent == 0)[: size // 2]
        e = np.concatenate([e, rng.uniform(0, 10, len(kids))])
        parent = np.concatenate([parent, kids])
        images = ["explorer.exe"] + ["app.exe"] * (len(e) - 1)
        cut = lineage.cut_at_roots(parent, images, ["explorer.exe"])
        for label, par in (("no roots", parent), ("OS roots", cut)):
            s = lineage.variant_scores("path", e, None, [par])
            out[label].append(int((s[1:] >= threshold).sum()))
    assert all(x == 0 for x in out["OS roots"]), "OS roots should keep benign descendants below the threshold"
    assert out["no roots"][-1] > out["no roots"][0], "without roots the tainted session should spread"
    fig, ax = plt.subplots(figsize=(6, 3.6))
    for label, v in out.items():
        ax.plot(sizes, v, marker="o", label=label)
    ax.set_xscale("log")
    ax.set_xlabel("benign children of a once-suspicious explorer.exe (log; half start a grandchild)")
    ax.set_ylabel(f"benign processes at or above {threshold:.0f}")
    ax.set_title("SYNTHETIC (c): roots stop large benign trees")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "synthetic_c_roots.png", dpi=150)
    plt.close(fig)
    return {"children": sizes, "threshold": threshold, "benign_above_threshold": out}


def check_masking(rng):
    """(d) A benign burst (20 moderate processes in 10 min) shortly before an attack chain."""
    bg_t, bg_pts = benign_stream(rng, 6, 1.0)
    burst_t = 7200 + np.sort(rng.uniform(0, 600, 20))
    burst_pts = np.tile([0.0, 8.0, 8.0], (20, 1))
    at_t = 8400 + 120 * np.arange(len(CHAIN_POINTS))
    t, pts, parent, is_att = merge(np.concatenate([bg_t, burst_t]), np.vstack([bg_pts, burst_pts]), at_t,
                                   CHAIN_POINTS)
    e = fused(pts)
    # thresholds: just above the highest score each accumulator reaches on benign data without the burst
    ref_t, ref_pts, ref_parent, _ = merge(bg_t, bg_pts, np.array([]), np.zeros((0, 3)))
    ref_e = fused(ref_pts)
    out = {}
    fig, axes = plt.subplots(2, 1, figsize=(7, 5), sharex=True)
    for ax, n in zip(axes, ("fixed 1 h", "lineage path")):
        thr = float(np.nextafter(scores(n, ref_t, ref_e, ref_pts, ref_parent).max(), np.inf))
        s = scores(n, t, e, pts, parent)
        starts = alerts.state_episode_starts(t, s, thr, COOLDOWN_S)
        hit = np.flatnonzero(is_att & (s >= thr))
        td = float(t[hit[0]]) if len(hit) else None
        opened = float(starts[starts <= td].max()) if td is not None else None
        out[n] = {"threshold": thr, "detected_at_s": td, "episode_opened_s": opened,
                  "masked": bool(td is not None and opened < at_t[0])}
        ax.plot(t / 3600, s, lw=0.8)
        ax.axhline(thr, color="k", ls="--", lw=0.8)
        ax.axvspan(7200 / 3600, 7800 / 3600, color="orange", alpha=0.3, label="benign burst")
        ax.axvspan(at_t[0] / 3600, at_t[-1] / 3600, color="red", alpha=0.3, label="attack chain")
        ax.set_ylabel(n)
        ax.legend(fontsize=7, loc="upper left")
    axes[-1].set_xlabel("hours")
    axes[0].set_title("SYNTHETIC (d): masking by a benign burst")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "synthetic_d_masking.png", dpi=150)
    plt.close(fig)
    assert out["fixed 1 h"]["masked"], "the window accumulator should be masked by the burst"
    assert out["lineage path"]["detected_at_s"] is not None and not out["lineage path"]["masked"], \
        "lineage should alert on the chain with a new episode"
    return out


# MAIN ------

def main():
    """Run the four checks with one seed, write JSON, Markdown and figures."""
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(SEED)
    report = {"label": "SYNTHETIC", "seed": SEED, "a_delay": check_delay(rng), "b_isolation": check_isolation(rng),
              "c_roots": check_roots(rng), "d_masking": check_masking(rng)}
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    a, b, c, d = report["a_delay"], report["b_isolation"], report["c_roots"], report["d_masking"]
    lines = ["# SYNTHETIC mechanism checks (not dataset results)", "",
             f"Controlled process trees, seed {SEED}, run through the real scoring code. Every check asserts its "
             "property; all passed. Figures in device_research/results/figures/synthetic_*.png.", "",
             "## (a) Delay invariance", "", "Score at the attack chain's last process (5 processes) per inter-step gap.",
             "", "| Accumulator | " + " | ".join(f"{g // 60} min" for g in a["gaps_s"]) + " |",
             "|---|" + "---|" * len(a["gaps_s"])]
    lines += [f"| {n} | " + " | ".join(f"{x:.1f}" for x in v) + " |" for n, v in a["score_at_last_step"].items()]
    lines += ["", "## (b) Benign activity outside the chain", "",
              "Score at the chain's last process per benign rate (benign evidence tripled).", "",
              "| Accumulator | " + " | ".join(f"{r}/min" for r in b["benign_rate_per_min"]) + " |",
              "|---|" + "---|" * len(b["benign_rate_per_min"])]
    lines += [f"| {n} | " + " | ".join(f"{s[-1]:.1f}" for s in v) + " |" for n, v in b["chain_scores"].items()]
    lines += ["", "## (c) Roots", "", f"explorer.exe scores 60 once and starts the given number of benign children; "
              "half of them start one grandchild each, so the tree holds 1.5 times as many descendants. Cells: "
              f"benign descendants at or above {c['threshold']:.0f} (path variant).", "",
              "| Direct children of explorer.exe | " + " | ".join(str(x) for x in c["children"]) + " |",
              "|---|" + "---|" * len(c["children"])]
    lines += [f"| {k} | " + " | ".join(str(x) for x in v) + " |" for k, v in c["benign_above_threshold"].items()]
    lines += ["", "## (d) Masking", "", "| Accumulator | Detected at (h) | Episode opened at (h) | Masked |",
              "|---|---|---|---|"]
    lines += [f"| {n} | {v['detected_at_s'] / 3600:.2f} | {v['episode_opened_s'] / 3600:.2f} | {v['masked']} |"
              for n, v in d.items()]
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
