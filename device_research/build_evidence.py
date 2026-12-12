"""Computes one part of a dataset's evidence cache (seedless, or one autoencoder seed), so parts can run in parallel.

Writes the same cache files the experiments read (device_research/evidence_cache.py); a part whose fingerprint and
process set already match is left as it is. --threads fixes TensorFlow's intra- and inter-op thread counts, so
parallel runs share the CPU; record the value with the results, since thread counts can change float rounding.

    python -m device_research.build_evidence optc seedless
    python -m device_research.build_evidence optc 3 --threads 4
"""

import argparse
import time

import tensorflow as tf

from device_research import evidence_cache
from device_research.experiments import optc_eval
from device_research.loaders import optc_ecar
from score.device import config


# MAIN ------

def main():
    """Build one part."""
    parser = argparse.ArgumentParser(description="Build one evidence cache part")
    parser.add_argument("dataset", choices=["optc"])
    parser.add_argument("part", help="seedless or a seed number")
    parser.add_argument("--threads", type=int, default=0, help="TensorFlow threads (0: TensorFlow's default)")
    a = parser.parse_args()
    if a.threads:
        tf.config.threading.set_intra_op_parallelism_threads(a.threads)
        tf.config.threading.set_inter_op_parallelism_threads(a.threads)
    dcfg = config.load()
    c = optc_ecar.cfg()
    days, root = c["lodo_days"], optc_ecar.cache_root()
    _, procs = optc_eval.frame()
    start = time.time()
    if a.part == "seedless":
        _, info = evidence_cache.seedless(procs, days, dcfg, 7, root)
        print(f"seedless: {len(procs)} processes, cached={info['cached']}", flush=True)
    else:
        seed = int(a.part)
        evidence_cache.autoencoder(procs, days, dcfg, seed, root, optc_eval.ae_matrix(c["count_cap"]),
                                   f"optc-counts-{c['feature_window_s']}")
        print(f"seed {seed}: {len(procs)} processes", flush=True)
    print(f"{a.part} done in {(time.time() - start) / 3600:.2f} h (threads {a.threads or 'default'})", flush=True)


if __name__ == "__main__":
    main()
