"""One summary across ATLASv2 and OpTC for the hybrid study, and the list of every variant tried.

Reads hybrid_atlasv2.json, hybrid_optc.json and lineage_selection.json; computes nothing new.
"""

import json

import numpy as np

from device_research.settings import REPO_ROOT


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
MD_FILE = RESULTS_DIR / "hybrid_summary.md"
ROWS = ["none", "v1_600s", "fixed_3600s", "cusum", "rba", "rba_centered", "nodlink", "lineage", "lineage_alt",
        "lineage_x", "hybrid", "hybrid_x"]
LABEL = {"none": "event-only", "v1_600s": "v1 chain", "fixed_3600s": "fixed 1 h", "cusum": "CUSUM",
         "rba": "RBA (Uetz et al.), trailing", "rba_centered": "RBA (Uetz et al.), centred +30 min",
         "nodlink": "NODLINK-style decay",
         "lineage": "lineage (selected)", "lineage_alt": "lineage, other roots", "lineage_x": "lineage + cross-host",
         "hybrid": "hybrid", "hybrid_x": "hybrid + cross-host"}


# HELPERS ------

def fa_mean(r, n, b):
    """Return false alerts per host-week averaged over hosts."""
    return float(np.mean([v for k, v in r["false_alerts"].items() if k.startswith(f"{n}/{b}/")]))


def worst_gap(r, n, b, spread):
    """Return the lowest detection over the fixed gaps (original spacing excluded), with masked and its gap."""
    cells = [(r["sensitivity"][f"{n}/{b}/{g}/none/{spread}"], g) for g in r["gaps_s"] if g != "original"]
    c, g = min(cells, key=lambda x: x[0]["detected"] - x[0]["masked"])
    return c, g


def fmt(c, unmasked=True):
    """Format a cell as unmasked detections (and masked if any)."""
    d = c["detected"] - (c["masked"] if unmasked else 0.0)
    return f"{d:.1f}" + (f" (+{c['masked']:.1f}m)" if c["masked"] else "")


# MAIN ------

def main():
    """Write the cross-dataset summary and the variant list."""
    res = {n: json.loads((RESULTS_DIR / f"hybrid_{n}.json").read_text(encoding="utf-8")) for n in ("atlasv2", "optc")}
    sel = json.loads((RESULTS_DIR / "lineage_selection.json").read_text(encoding="utf-8"))
    a, o = res["atlasv2"], res["optc"]
    na, no = len(a["units"]), len(o["units"])
    lines = ["# Hybrid study: summary across ATLASv2 and OpTC", "",
             f"Units: ATLASv2 {na} attack captures, OpTC {no} (scenario, host) pairs. Unmasked detections, mean over "
             "5 seeds; `(+x m)` adds detections that fell inside an alert already open from benign activity. "
             "Worst gap: the lowest detection over fixed inter-step gaps (1 min to 6 h on ATLASv2, to 24 h on "
             "OpTC). FA: false alerts per host-week on benign test streams, mean over hosts.", "",
             f"Selected lineage: ATLASv2 {a['selected']}, OpTC {o['selected']}.", ""]
    for b in a["budgets"]:
        lines += [f"## Budget {b}/host-week", "",
                  f"| Detector | ATLASv2 1x /{na} | ATLASv2 worst gap | ATLASv2 split worst gap | ATLASv2 FA | "
                  f"OpTC 1x /{no} | OpTC worst gap | OpTC FA |", "|---|---|---|---|---|---|---|---|"]
        for n in ROWS:
            wa, ga = worst_gap(a, n, b, "single")
            ws, gs = worst_gap(a, n, b, "split")
            wo, go = worst_gap(o, n, b, "single")
            lines.append(f"| {LABEL[n]} | {fmt(a['x1'][f'{n}/{b}/none'])} | {fmt(wa)} ({ga}) | {fmt(ws)} ({gs}) | "
                         f"{fa_mean(a, n, b):.1f} | {fmt(o['x1'][f'{n}/{b}/none'])} | {fmt(wo)} ({go}) | "
                         f"{fa_mean(o, n, b):.1f} |")
        lines.append("")
    lines += ["## Every variant tried and how it was chosen", "",
              "| Variant | Where | How chosen |", "|---|---|---|",
              "| event-only, v1 chain (600 s), fixed windows 10 min / 1 h / 24 h, CUSUM, multi-timescale decay | "
              "device-v2-calibrated onward | fixed by design (window lengths, half-lives, CUSUM drift rule in config); "
              "not tuned on test |",
              "| lineage path sum and lineage tree sum, data-driven roots | device-v2-lineage, device-v2-optc | roots "
              "from train days by the descendant-share / child-image rule; variants fixed by design |",
              "| fixed OS root set | device-v2-hybrid | defined a priori (Windows session, logon and service hosts) |",
              "| lineage path, top-m (m = 2, 3, 5), sources; each with rule or OS roots (10 candidates) | "
              "device-v2-hybrid | leave-one-day-out on calibration days with the rule in config/device.yaml "
              "lineage.selection, committed before evaluation (lineage_selection.md) |",
              f"| hybrid budget split, event share {', '.join(str(s) for s in [0.0, 0.25, 0.5, 0.75, 1.0])} | "
              "device-v2-hybrid | 0.5 fixed in config before testing; the others reported as a sweep only |",
              "| cross-host link (lateral ports, 60 s window, 5 s clock slack) | device-v2-hybrid | fixed in config "
              "before testing |",
              "| RBA (Uetz et al. CATS: rule level + accumulation 1 min + variety 1 h, weights 0.15/0.30/0.55; "
              "trailing and centred windows) and NODLINK-style decay (eps 0.8 per 10 s) | research-strengthen | "
              "pre-registered in config/device.yaml prior_baselines before any run; weights from the paper's mean "
              "optimised weights, not tuned here |", ""]
    for name, d in sel["datasets"].items():
        feas = [c["name"] for c in d["candidates"] if c["feasible"]]
        lines.append(f"Selection on {name}: {d['selected']['name']}; feasible candidates: {', '.join(feas)}.")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
