# Camera-ready latency measurement for the endpoint scoring pipeline
# Scores events through endpoint_model.compute_chain_scores with the committed autoencoder
# at its 99th-percentile threshold (syscall_vocab.json "threshold"), default TensorFlow threading.
# Uses the 34 attack scenario events + 100 clean baseline events.
#
# Measurements:
#   - full pipeline (rules + autoencoder + chain), single-event calls: 50 warmup, 1,000 timed
#   - autoencoder forward pass alone (direct model call), same single-event calls: 50 warmup, 1,000 timed
#   - one batched predict over all event vectors: median of 20 runs after warmup, amortized per event
#   - each attack scenario scored in step order with real prior history: 5 warmup passes, 100 timed,
#     per-event time = scenario call time / scenario events
# A single-event call scores one event in isolation, so the chain lookback runs over zero prior events;
# the scenario-ordered run is where later events scan real prior events on the same device.
# Output saved to results/latency_camera_ready.json
#
# Usage:
#   from the repository root:
#   python -m score.device.v1.measure_latency

import json
import os
import platform
import sys
import time
import numpy as np
from datetime import datetime, timezone
from pathlib import Path

from score.device.v1 import endpoint_model as em
from score.device.v1.paths import DEFAULT_ATTACK_FILE, DEFAULT_BASELINE_FILE, MODEL_DIR, RESULTS_DIR

VOCAB_FILE = MODEL_DIR / "syscall_vocab.json"
OUTPUT_FILE = RESULTS_DIR / "latency_camera_ready.json"

WARMUP_CALLS = 50
TIMED_CALLS = 1000
BATCH_WARMUP_RUNS = 5
BATCH_TIMED_RUNS = 20
SCENARIO_WARMUP_PASSES = 5
SCENARIO_TIMED_PASSES = 100


# ENVIRONMENT ----------------------------------------

def cpu_model():
    """Return the CPU brand string using only the standard library."""
    system = platform.system()
    try:
        if system == "Windows":
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                 r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        if system == "Linux":
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
        if system == "Darwin":
            import subprocess
            return subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    except Exception:
        pass
    return platform.processor() or "unknown"


def environment_info():
    """Collect CPU, OS and library versions for the results file."""
    import tensorflow as tf
    import keras
    return {
        "cpu_model": cpu_model(),
        "logical_cores": os.cpu_count(),
        "os": platform.platform(),
        "python": platform.python_version(),
        "tensorflow": tf.__version__,
        "keras": keras.__version__,
        "tf_intra_op_threads": tf.config.threading.get_intra_op_parallelism_threads(),
        "tf_inter_op_threads": tf.config.threading.get_inter_op_parallelism_threads(),
    }


# HELPERS ----------------------------------------

def tf_vector(trace):
    """Build the term-frequency vector exactly as endpoint_model.score_anomaly does."""
    vec = np.zeros(len(em._L2_VOCAB), dtype=np.float32)
    for sid in trace:
        idx = em._L2_VOCAB.get(sid)
        if idx is not None:
            vec[idx] += 1
    vec /= len(trace)
    return vec


def stats_ms(times_s):
    """Return mean, std and median in milliseconds for a list of durations in seconds."""
    ms = np.array(times_s) * 1000.0
    return {"mean_ms": float(np.mean(ms)), "std_ms": float(np.std(ms, ddof=1)),
            "median_ms": float(np.median(ms)), "n": len(ms)}


def time_single_calls(fn, items):
    """Warm up, then time fn on single items cycling through the list."""
    for i in range(WARMUP_CALLS):
        fn(items[i % len(items)])
    times = []
    for i in range(TIMED_CALLS):
        item = items[i % len(items)]
        start = time.perf_counter()
        fn(item)
        times.append(time.perf_counter() - start)
    return times


# MAIN ----------------------------------------

def main():
    with open(DEFAULT_ATTACK_FILE) as f:
        attack = json.load(f)
    with open(DEFAULT_BASELINE_FILE) as f:
        baseline = json.load(f)
    with open(VOCAB_FILE) as f:
        saved = json.load(f)
    events = attack + baseline
    print(f"Loaded {len(attack)} attack events and {len(baseline)} baseline events")

    # load the committed model the same way the evaluation does; threshold comes from syscall_vocab.json
    em._load_layer2()
    if em._L2_MODEL is None:
        sys.exit("Layer 2 model failed to load")
    if saved.get("threshold_percentile") != 99 or em._L2_THRESHOLD != float(saved["threshold"]):
        sys.exit("Loaded threshold is not the 99th-percentile threshold")

    env = environment_info()

    # full pipeline: rules + autoencoder + chain via compute_chain_scores
    full_times = time_single_calls(lambda e: em.compute_chain_scores([e]), events)

    # autoencoder forward pass alone, same direct model call as score_anomaly
    vectors = [tf_vector(e["syscall_trace"]).reshape(1, -1) for e in events]
    ae_times = time_single_calls(lambda v: em._L2_MODEL(v, training=False).numpy(), vectors)

    # attack scenarios scored in step order so later events scan real prior history
    scenarios = {}
    for e in attack:
        scenarios.setdefault(e.get("scenario"), []).append(e)
    scenarios = [sorted(evs, key=lambda e: e.get("scenario_step") or 0) for evs in scenarios.values()]
    for _ in range(SCENARIO_WARMUP_PASSES):
        for evs in scenarios:
            em.compute_chain_scores(evs)
    scenario_times = []
    contributing = []
    for _ in range(SCENARIO_TIMED_PASSES):
        for evs in scenarios:
            start = time.perf_counter()
            results = em.compute_chain_scores(evs)
            scenario_times.append((time.perf_counter() - start) / len(evs))
            contributing.extend(r["chain_contributing_events"] for r in results)

    # one batched predict over all event vectors
    batch = np.vstack(vectors)
    for _ in range(BATCH_WARMUP_RUNS):
        em._L2_MODEL.predict(batch, verbose=0)
    batch_times = []
    for _ in range(BATCH_TIMED_RUNS):
        start = time.perf_counter()
        em._L2_MODEL.predict(batch, verbose=0)
        batch_times.append(time.perf_counter() - start)
    batch_median_ms = float(np.median(batch_times) * 1000.0)

    output = {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "environment": env,
        "setup": {
            "events": {"attack": len(attack), "baseline": len(baseline), "total": len(events)},
            "model": "data/models/autoencoder_model.keras",
            "threshold": em._L2_THRESHOLD,
            "threshold_percentile": saved["threshold_percentile"],
            "timer": "time.perf_counter",
            "warmup_calls": WARMUP_CALLS,
            "timed_calls": TIMED_CALLS,
            "tensorflow_threading": "default (no thread limits, no CPU affinity)",
            "std": "sample standard deviation (ddof=1)",
            "notes": "full pipeline = endpoint_model.compute_chain_scores([event]); each call scores one "
                     "event in isolation, so the chain lookback runs over zero prior events. "
                     "Autoencoder alone = model(vec.reshape(1, -1), training=False).numpy(), the call "
                     "score_anomaly makes; vectors are built before timing. Scenario-ordered = "
                     "compute_chain_scores(scenario events sorted by step), one sample per scenario call "
                     "divided by its event count.",
        },
        "full_pipeline_single_event": stats_ms(full_times),
        "autoencoder_forward_single_event": stats_ms(ae_times),
        "batched_predict": {
            "batch_size": len(events),
            "warmup_runs": BATCH_WARMUP_RUNS,
            "timed_runs": BATCH_TIMED_RUNS,
            "median_ms_per_batch": batch_median_ms,
            "amortized_ms_per_event": batch_median_ms / len(events),
        },
        "scenario_ordered_full_pipeline": {
            "scenarios": len(scenarios),
            "events": sum(len(evs) for evs in scenarios),
            "warmup_passes": SCENARIO_WARMUP_PASSES,
            "timed_passes": SCENARIO_TIMED_PASSES,
            "mean_chain_contributing_events": float(np.mean(contributing)),
            "max_chain_contributing_events": int(max(contributing)),
            "per_event": stats_ms(scenario_times),
        },
    }

    full = output["full_pipeline_single_event"]
    ae = output["autoencoder_forward_single_event"]
    bp = output["batched_predict"]
    sc = output["scenario_ordered_full_pipeline"]
    print(f"\nCPU: {env['cpu_model']}  ({env['logical_cores']} logical cores)")
    print(f"OS: {env['os']}  Python {env['python']}  TF {env['tensorflow']}  Keras {env['keras']}")
    print(f"\n{'Measurement':<34}  {'Mean ms':>9}  {'Std ms':>9}  {'Median ms':>9}")
    print(f"{'Full pipeline, single event':<34}  {full['mean_ms']:>9.3f}  {full['std_ms']:>9.3f}  {full['median_ms']:>9.3f}")
    print(f"{'Autoencoder forward, single event':<34}  {ae['mean_ms']:>9.3f}  {ae['std_ms']:>9.3f}  {ae['median_ms']:>9.3f}")
    scp = sc["per_event"]
    print(f"{'Scenario-ordered, per event':<34}  {scp['mean_ms']:>9.3f}  {scp['std_ms']:>9.3f}  {scp['median_ms']:>9.3f}")
    print(f"  ({sc['scenarios']} scenarios, {sc['events']} events, mean {sc['mean_chain_contributing_events']:.2f} "
          f"/ max {sc['max_chain_contributing_events']} contributing prior events)")
    print(f"\nBatched predict ({bp['batch_size']} events): median {bp['median_ms_per_batch']:.3f} ms per batch, "
          f"{bp['amortized_ms_per_event']:.4f} ms per event amortized")

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=2)
    print(f"\nResults saved to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
