"""Scores ATLASv2 test streams with the published v1 model, one capture at a time."""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
from collections import Counter
from pathlib import PureWindowsPath

import pandas as pd

from device_research.loaders import atlasv2
from device_research.settings import REPO_ROOT, load_config
from score.device.v1 import endpoint_model as em


# SETTINGS ------

OUTPUT_FILE = REPO_ROOT / "device_research" / "results" / "v1_on_atlasv2.json"

# Event fields each v1 rule reads (from endpoint_model.py)
V1_RULE_INPUTS = {
    "R1": {"desc": "agent suspicious flag", "needs": ["suspicious"]},
    "R2": {"desc": "known-bad process name", "needs": ["process_name"]},
    "R3": {"desc": "USB-launched executable", "needs": ["event_type:usb_event", "new_executable_started"]},
    "R4": {"desc": "sustained CPU spike", "needs": ["cpu_percent", "baseline_cpu", "duration_seconds"]},
    "R5": {"desc": "brief CPU spike", "needs": ["cpu_percent", "baseline_cpu"]},
    "R6": {"desc": "security component disabled", "needs": ["event_type:security_change", "new_status"]},
    "L2": {"desc": "autoencoder on Linux syscall traces", "needs": ["syscall_trace"]},
}
REASON_PREFIXES = {
    "Suspicious process flag": "R1",
    "Known-bad process": "R2",
    "USB triggered executable": "R3",
    "Sustained CPU spike": "R4",
    "Brief CPU spike": "R5",
    "Security component disabled": "R6",
}
# Fields the adapter can fill from Sysmon; event_type is always sysmon_<id>
ADAPTER_FIELDS = {"event_id", "device_id", "event_type", "timestamp", "process_name", "user", "scenario"}


def exp_cfg():
    """Return this experiment's config section."""
    return load_config()["experiments"]["v1_on_atlasv2"]


# ADAPTER ------

def process_name(image):
    """Return the v1-style process name: lowercase file name without .exe."""
    if not image:
        return ""
    name = PureWindowsPath(image).name.lower()
    return name[:-4] if name.endswith(".exe") else name


def to_v1_event(row):
    """Map one Sysmon event to the v1 event shape, filling only fields Sysmon provides."""
    return {
        "event_id": f"{row.capture_id}:{row.record_id}",
        "device_id": row.host,
        "event_type": f"sysmon_{row.event_id}",
        "timestamp": row.timestamp.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00"),
        "process_name": process_name(row.image),
        "user": row.user,
        "scenario": row.attack_name,
    }


def rules_that_can_fire():
    """Return, per v1 rule, whether the adapter can supply every field it reads."""
    out = {}
    for rule, spec in V1_RULE_INPUTS.items():
        fields = [n.split(":")[0] for n in spec["needs"]]
        typed = [n for n in spec["needs"] if ":" in n]
        out[rule] = {"desc": spec["desc"], "can_fire": all(f in ADAPTER_FIELDS for f in fields) and not typed}
    return out


# SCORING ------

def score_stream(df, chunk_seconds):
    """Score a stream with v1 in time chunks, each with v1's window of lookback, matching one full pass."""
    if df.empty:
        return pd.DataFrame()
    secs = (df["timestamp"] - df["timestamp"].min()).dt.total_seconds()
    results = []
    start, end = 0.0, secs.max()
    while start <= end:
        core = (secs >= start) & (secs < start + chunk_seconds)
        if core.any():
            context = (secs >= start - em.WINDOW_SECONDS) & (secs < start + chunk_seconds)
            events = [to_v1_event(r) for r in df[context].itertuples()]
            core_ids = {f"{r.capture_id}:{r.record_id}" for r in df[core].itertuples()}
            results += [r for r in em.compute_chain_scores(events) if r["event_id"] in core_ids]
        start += chunk_seconds
    out = pd.DataFrame(results)
    out["rules"] = out["rule_reasons"].map(reason_rules)
    keys = df.assign(event_key=df["capture_id"] + ":" + df["record_id"].astype(str))
    return out.merge(keys[["event_key", "process_guid", "label"]], left_on="event_id", right_on="event_key")


def reason_rules(reasons):
    """Return the v1 rule ids behind a list of rule reasons."""
    return [rule for text in reasons for prefix, rule in REASON_PREFIXES.items() if text.startswith(prefix)]


def worst_severity(scored):
    """Return each process GUID's highest v1 severity."""
    order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    ranked = scored.dropna(subset=["process_guid"]).assign(rank=scored["severity"].map(order))
    top = ranked.groupby("process_guid")["rank"].max()
    names = {v: k for k, v in order.items()}
    return top.map(names)


def fired_counts(scored):
    """Count events where each rule, Layer 2 and Layer 3 added points."""
    counts = Counter(rule for rules in scored["rules"] for rule in rules)
    counts["L2"] = int((scored["layer2_anomaly_score"] > 0).sum())
    counts["L3"] = int((scored["layer3_chain_points"] > 0).sum())
    return dict(counts)


# REPORTING ------

def attack_row(capture_id, scored, labels, cfg):
    """Summarise one attack capture."""
    worst = worst_severity(scored)
    lab = labels[labels["capture_id"] == capture_id]
    lab_sev = lab["process_guid"].map(worst).fillna("NONE")
    benign_guids = set(scored.loc[scored["label"] == "benign", "process_guid"].dropna())
    benign_sev = worst[worst.index.isin(benign_guids)]
    return {
        "capture": capture_id,
        "labeled": len(lab),
        "observable": int((lab["status"] == "observable").sum()),
        "medium_plus": int(lab_sev.isin(cfg["medium_plus"]).sum()),
        "high_plus": int(lab_sev.isin(cfg["high_plus"]).sum()),
        "benign_processes": len(benign_sev),
        "benign_medium_plus": int(benign_sev.isin(cfg["medium_plus"]).sum()),
        "events": len(scored),
        "max_score": float(scored["composite_score"].max()),
        "fired": fired_counts(scored),
    }


def benign_row(host, scored, df, cfg):
    """Summarise one host's benign test background."""
    worst = worst_severity(scored)
    span_days = (df["timestamp"].max() - df["timestamp"].min()).total_seconds() / 86400
    flagged = int(worst.isin(cfg["medium_plus"]).sum())
    return {
        "host": host,
        "days": round(span_days, 2),
        "events": len(scored),
        "processes": len(worst),
        "medium_plus": flagged,
        "high_plus": int(worst.isin(cfg["high_plus"]).sum()),
        "false_alerts_per_week": round(flagged / span_days * cfg["days_per_week"], 2) if span_days else None,
        "max_score": float(scored["composite_score"].max()),
        "fired": fired_counts(scored),
    }


def print_report(report):
    """Print the per-attack and per-host tables."""
    print(f"\n{'capture':<8} {'labeled':>7} {'observ':>6} {'Med+':>5} {'High+':>5} {'benign':>6} {'bMed+':>5} {'max':>6}  fired")
    for r in report["attacks"]:
        print(f"{r['capture']:<8} {r['labeled']:>7} {r['observable']:>6} {r['medium_plus']:>5} {r['high_plus']:>5} "
              f"{r['benign_processes']:>6} {r['benign_medium_plus']:>5} {r['max_score']:>6.2f}  {r['fired']}")
    print(f"\n{'host':<5} {'labeled':>7} {'observ':>6} {'Med+':>5} {'High+':>5}")
    for h in report["hosts"]:
        print(f"{h['host']:<5} {h['labeled']:>7} {h['observable']:>6} {h['medium_plus']:>5} {h['high_plus']:>5}")
    print(f"\n{'benign':<5} {'days':>5} {'events':>7} {'procs':>6} {'Med+':>5} {'High+':>5} {'FA/wk':>6} {'max':>6}  fired")
    for b in report["benign"]:
        print(f"{b['host']:<5} {b['days']:>5} {b['events']:>7} {b['processes']:>6} {b['medium_plus']:>5} "
              f"{b['high_plus']:>5} {b['false_alerts_per_week']!s:>6} {b['max_score']:>6.2f}  {b['fired']}")
    print("\nv1 rules that can fire on Sysmon:", {k: v["can_fire"] for k, v in report["rules_can_fire"].items()})
    print("v1 rules that fired:", report["rules_fired"])


# MAIN ------

def main():
    """Score every attack capture and the benign test background, then write the results."""
    em._load_layer2()
    cfg = exp_cfg()
    labels = atlasv2.load_labels()
    hosts = atlasv2.cfg()["hosts"]
    report = {"attacks": [], "hosts": [], "benign": [], "rules_can_fire": rules_that_can_fire(),
              "layer2_loaded": em._L2_MODEL is not None}
    fired = Counter()
    for capture_id in atlasv2.capture_ids():
        df = atlasv2.load_stream(capture_id)
        if capture_id.endswith("-benign"):
            df = df[df["split"] == "test"].reset_index(drop=True)
            scored = score_stream(df, cfg["chunk_seconds"])
            report["benign"].append(benign_row(capture_id.split("-")[0], scored, df, cfg))
            fired.update(report["benign"][-1]["fired"])
        else:
            scored = score_stream(df, cfg["chunk_seconds"])
            report["attacks"].append(attack_row(capture_id, scored, labels, cfg))
            fired.update(report["attacks"][-1]["fired"])
        print(f"{capture_id}: scored {len(scored)} events", flush=True)
    for host in hosts:
        rows = [r for r in report["attacks"] if r["capture"].startswith(host + "-")]
        report["hosts"].append({"host": host, **{k: sum(r[k] for r in rows)
                                                 for k in ("labeled", "observable", "medium_plus", "high_plus")}})
    report["rules_fired"] = {k: v for k, v in fired.items() if v}
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print_report(report)
    print(f"\nResults written to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
