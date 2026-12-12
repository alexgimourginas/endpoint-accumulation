"""Builds the device model bundle the app scores live events with, from the ATLASv2 calibration days only.

Same recipe as the experiments' final refit (device_research/evidence.py): Sigma rule weights from fire rates, novelty
memory and one autoencoder (seed 1) fit on every calibration day; calibrators from the cached out-of-fold raw
scores of those days; the lineage variant and root set chosen by the pre-registered selection
(results/lineage_selection.json); alert thresholds per budget from the out-of-fold lineage streams. Writes
DATA_DIR/<device_scoring.bundle_dir> (config/ingest.yaml), outside Git.

    python -m device_research.build_device_bundle
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
from datetime import datetime, timezone

import numpy as np
import yaml

from device_research import evidence as ev
from device_research import evidence_cache
from device_research import hybrid as hy
from device_research.settings import REPO_ROOT, data_dir
from score.device import autoencoder, config, features, novelty, sigma_layer


# SETTINGS ------

SEED = 1
BUDGETS = [1, 2, 5]
DAYS_PER_WEEK = 7


def bundle_dir():
    """Return the bundle folder from config/ingest.yaml."""
    with open(REPO_ROOT / "config" / "ingest.yaml", "r", encoding="utf-8") as f:
        return data_dir() / yaml.safe_load(f)["device_scoring"]["bundle_dir"]


# MAIN ------

def main():
    """Fit, calibrate and write the bundle."""
    dcfg = config.load()
    ccfg = dcfg["calibrated"]
    ds = hy.load_atlasv2()
    procs, days = ds.procs, ds.days
    cal = np.isin(procs["day"].to_numpy(), days)
    out = bundle_dir()
    out.mkdir(parents=True, exist_ok=True)

    # Sigma: converted rules and weights from fire rates on every calibration day
    rules, hits = ev.sigma_hits(procs, dcfg)
    keys = set(procs.index[cal])
    fires = {rid: sum(1 for k in ks if k in keys) for rid, ks in hits.items()}
    scfg = ccfg["sources"]["sigma"]
    weights = sigma_layer.rule_weights(rules, fires, scfg["level_weights"],
                                       ev.host_weeks(procs, cal, DAYS_PER_WEEK), scfg["noisy_fires_per_host_week"])

    # Novelty memory per host and the autoencoder, fit on every calibration day
    memory = novelty.build_memory(procs[cal])
    size = ccfg["sources"]["autoencoder"]["feature_size"]
    model = autoencoder.train(features.ae_matrix(procs[cal], size), SEED, dcfg["layer2_windows"])
    model.save(out / "autoencoder.keras")

    # Calibrators: the out-of-fold raw scores of the calibration days (cached by the experiments)
    raw, _ = evidence_cache.seedless(procs, days, dcfg, DAYS_PER_WEEK)
    raw = dict(raw, autoencoder=evidence_cache.autoencoder(procs, days, dcfg, SEED))
    np.savez(out / "calibrators.npz", **{s: np.sort(raw[s][cal]) for s in ev.SOURCES})

    # Lineage: pre-registered variant and roots, thresholds on the out-of-fold lineage streams
    sel = json.loads((REPO_ROOT / "device_research" / "results" / "lineage_selection.json").read_text(encoding="utf-8"))
    sel = sel["datasets"]["atlasv2"]["selected"]
    roots = dcfg["lineage"]["os_roots"] if sel["roots"] == "os" else ds.rule_roots
    pts = ev.lodo_points(raw, procs, days, ccfg)
    full = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"])
    P = np.column_stack([pts[s] for s in ev.SOURCES])
    par = hy.local_parents(ds, hy.raw_parents(ds), roots)
    s_oof = hy.lineage_scores((sel["variant"], sel["m"]), full, P, [par], hy.groups(ds, cal, cross=False))
    thr = ev.budget_thresholds(procs, s_oof, cal, BUDGETS, ev.host_weeks(procs, cal, DAYS_PER_WEEK),
                               ccfg["alert_cooldown_s"])

    bundle = {
        "dataset": "ATLASv2", "calibration_days": days, "seed": SEED,
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "variant": sel["variant"], "roots_name": sel["roots"], "roots": roots,
        "thresholds": {str(b): float(thr[b][0]) for b in BUDGETS},
        "caps": {s: ccfg["sources"][s]["cap"] for s in ev.SOURCES},
        "p_floor": ccfg["p_floor"], "p_zero": ccfg["p_zero"], "fusion_cap": ccfg["fusion"]["cap"],
        "feature_size": size,
        "sigma_rules": [{"id": r["id"], "title": r["title"], "level": r["level"], "sql": r["sql"]}
                        for r in rules if not r["skipped"]],
        "sigma_weights": weights,
    }
    (out / "bundle.json").write_text(json.dumps(bundle, indent=1), encoding="utf-8")
    (out / "novelty.json").write_text(json.dumps(
        {h: {"exes": sorted(m[0]), "pairs": sorted(list(p) for p in m[1]), "templates": sorted(m[2])}
         for h, m in memory.items()}), encoding="utf-8")
    print(f"bundle written to {out}: {len(bundle['sigma_rules'])} rules, thresholds {bundle['thresholds']}")


if __name__ == "__main__":
    main()
