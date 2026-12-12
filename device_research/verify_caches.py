"""Checks that a DATA_DIR (for example one restored from a backup) holds valid caches for the experiments.

For each dataset: the Parquet caches load; the evidence caches (seedless and every seed) load with the
fingerprint the current config expects and cover every process (evidence_cache.load returns None otherwise);
the derived files the later experiments need are present; the Sigma and OpTC label checkouts sit at the pinned
commits. Raw logs are not needed. Exit code 1 if anything fails.

    python -m device_research.verify_caches
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import subprocess
import sys

from device_research import evidence as ev
from device_research import evidence_cache as ec
from device_research.settings import data_dir, load_config
from score.device import config


# CHECKS ------

def evidence_ok(procs, days, dcfg, root, tag, label):
    """Return [(check, ok)] for the seedless and per-seed evidence caches of one dataset."""
    out = []
    fp = ec.fingerprint(dcfg, days, "seedless")
    out.append((f"{label} evidence seedless", ec.load(procs, "seedless", ["sigma", "novelty"], fp, root) is not None))
    for seed in dcfg["layer2_windows"]["seeds"]:
        part = f"seed{seed}"
        fp = ec.fingerprint(dcfg, days, part, tag)
        out.append((f"{label} evidence {part}", ec.load(procs, part, ["autoencoder"], fp, root) is not None))
    return out


def git_head(path):
    """Return the commit checked out in a folder, or None."""
    try:
        return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def main():
    """Run every check and print a table; exit 1 on any failure."""
    dcfg, rcfg = config.load(), load_config()
    root = data_dir()
    checks = []

    # ATLASv2
    from device_research.experiments.v2_calibrated_1x import process_frame
    from device_research.loaders import atlasv2
    days = rcfg["atlasv2"]["lodo_days"]
    procs = ev.add_lodo_columns(process_frame(), days)
    checks.append(("atlasv2 process creations", len(procs) == 65488))
    checks.append(("atlasv2 parent GUID column", "parent_process_guid" in procs.columns))
    checks.append(("atlasv2 first_action.parquet", atlasv2.first_action_path().exists()))
    checks += evidence_ok(procs, days, dcfg, None, "", "atlasv2")

    # OpTC
    from device_research.experiments.optc_eval import frame
    from device_research.loaders import optc_ecar
    ocfg = optc_ecar.cfg()
    _, oprocs = frame()
    # 15 hosts of the research-strengthen host rule (0051, 0069, ... 0462); the 5-host set had 330015
    checks.append(("optc process creations", len(oprocs) == 709653))
    checks.append(("optc hosts", sorted(oprocs["host"].unique()) == sorted(optc_ecar.host_name(h) for h in ocfg["hosts"])))
    for f in ("flows.parquet", "lateral.parquet", "event_types.json"):
        checks.append((f"optc {f}", (optc_ecar.cache_root() / f).exists()))
    checks.append(("optc index.csv", (root / ocfg["dir"] / "index.csv").exists()))
    checks.append(("optc ground truth", (root / ocfg["dir"] / ocfg["labels_dir"]
                                         / "ground_truth_corrected_sc1_updated.csv").exists()))
    checks += evidence_ok(oprocs, ocfg["lodo_days"], dcfg, optc_ecar.cache_root(),
                          f"optc-counts-{ocfg['feature_window_s']}", "optc")

    # pinned checkouts and derived outputs
    sig = dcfg["layer1_sigma"]["rules"]
    checks.append(("sigma at pinned commit", git_head(root / sig["checkout_dir"]) == sig["commit"]))
    checks.append(("sigma process_creation rules", (root / sig["checkout_dir"] / sig["rules_subdir"]).exists()))
    checks.append(("reapr atlasv2 labels", (root / rcfg["atlasv2"]["reapr_dir"] / "h1-s1.labels").exists()))
    for n in ("atlasv2", "optc"):
        checks.append((f"raw hybrid outcomes {n}", (root / "derived" / f"hybrid_raw_{n}.json.gz").exists()))

    width = max(len(c) for c, _ in checks)
    for c, ok in checks:
        print(f"{c:<{width}}  {'OK' if ok else 'FAIL'}")
    bad = [c for c, ok in checks if not ok]
    print(f"\n{len(checks) - len(bad)} of {len(checks)} checks passed (DATA_DIR={root})")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
