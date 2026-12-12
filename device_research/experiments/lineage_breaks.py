"""Lineage breaks in the real ATLASv2 attacks: no log changes, only the recorded parent links.

For each attack capture, the labeled (observable) attack process creations are joined by their resolved parent
links. A process whose parent is not an earlier attack process starts a new connected component: a break in the
attack's lineage (the first one is the initial foothold). At each break this reports what the parent was
(user shell, service, scheduled task, WMI, a non-attack process, or unknown because it started before the
capture) and what evidence the breaking process itself carries (Sigma rules, novelty), against the same
evidence on non-break attack processes and on benign test processes.

conhost.exe is left out of the components: on Windows 7 the console host is created by csrss.exe, not by the
console program, so it never joins its program's lineage.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

import numpy as np

from device_research import evidence as ev
from device_research import evidence_cache
from device_research import lineage as rl
from device_research.experiments.v2_evidence_1x import load_events
from device_research.settings import REPO_ROOT, load_config
from score.device import config
from score.device.features import basename


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "lineage_breaks.json"
MD_FILE = RESULTS_DIR / "lineage_breaks.md"
# Console hosts are children of csrss.exe on Windows 7, an OS artifact rather than a break
CONSOLE_HOST = "conhost.exe"
# Parent image -> how the new lineage was started
PARENT_KIND = {
    "explorer.exe": "user shell",
    "services.exe": "service (services.exe)",
    "svchost.exe": "service host (svchost.exe)",
    "taskeng.exe": "scheduled task (taskeng.exe)",
    "taskhost.exe": "scheduled task host (taskhost.exe)",
    "wmiprvse.exe": "WMI (wmiprvse.exe)",
    "winlogon.exe": "logon (winlogon.exe)",
}


# HELPERS ------

def name(path):
    """Return a lowercase executable name."""
    return basename(path).lower() if isinstance(path, str) else ""


def parent_kind(parent_pos, method, procs, attack_set):
    """Classify the parent of a breaking process."""
    if parent_pos < 0:
        return "unknown (started before the capture)" if method == "none" else "unresolved"
    pname = name(procs["image"].iloc[parent_pos])
    if pname in PARENT_KIND:
        return PARENT_KIND[pname]
    return f"non-attack process ({pname})"


def rate(mask, values):
    """Return the share of rows under the mask with a positive value, or None."""
    return float((values[mask] > 0).mean()) if mask.any() else None


# ANALYSIS ------

def main():
    """Count components per attack, describe each break, and compare evidence at breaks."""
    dcfg = config.load()
    days = load_config()["atlasv2"]["lodo_days"]
    events = ev.add_lodo_columns(load_events(), days)
    procs = events[events["event_id"] == 1].sort_values(["stream", "t", "record_id"], kind="stable")
    parent, method = rl.stream_links(events, procs, "capture_id")
    raw, _ = evidence_cache.seedless(procs, days, dcfg, 7)
    rules, hits = ev.sigma_hits(procs, dcfg)
    titles = {r["id"]: r["title"] for r in rules}
    pos = {k: i for i, k in enumerate(procs.index)}
    rule_titles = [[] for _ in range(len(procs))]
    for rid, keys in hits.items():
        for k in keys:
            rule_titles[pos[k]].append(titles[rid])
    sigma_any = np.array([len(x) > 0 for x in rule_titles], dtype=float)
    roots = {r.lower() for r in dcfg["lineage"]["roots"]}

    label = procs["label"].to_numpy()
    capture = procs["capture_id"].to_numpy()
    t = procs["t"].to_numpy()
    is_break = np.zeros(len(procs), bool)
    attacks = {}
    for cap in sorted(set(capture[label == "attack"])):
        idx = np.flatnonzero((capture == cap) & (label == "attack"))
        idx = idx[np.argsort(t[idx], kind="stable")]
        members = set()
        breaks = []
        idx = np.array([i for i in idx if name(procs["image"].iloc[i]) != CONSOLE_HOST])
        for k, i in enumerate(idx):
            p = parent[i]
            if p in members:
                members.add(i)
                continue
            members.add(i)
            is_break[i] = True
            breaks.append({
                "order": k, "time_from_first_s": float(t[i] - t[idx[0]]),
                "image": name(procs["image"].iloc[i]),
                "command_line": str(procs["command_line"].iloc[i])[:160],
                "parent_image": name(procs["image"].iloc[p]) if p >= 0 else name(procs["parent_image"].iloc[i]),
                "parent_kind": parent_kind(p, method[i], procs, members),
                "parent_is_root": bool(p >= 0 and name(procs["image"].iloc[p]) in roots),
                "link_method": method[i],
                "sysmon_parent_image": name(procs["parent_image"].iloc[i]) or "-",
                "parent_pid": int(procs["parent_pid"].iloc[i]) if procs["parent_pid"].iloc[i] is not None else None,
                "sigma": sorted(set(rule_titles[i])),
                "novelty_keys": int(raw["novelty"][i]),
            })
        n_console = int(((capture == cap) & (label == "attack")).sum()) - len(idx)
        attacks[cap] = {"processes": len(idx), "console_hosts": n_console, "components": len(breaks),
                        "breaks": breaks}

    attack_rows = label == "attack"
    benign_test = (procs["part"] == "test_background").to_numpy()
    groups = {"break processes": is_break, "non-break attack processes": attack_rows & ~is_break,
              "benign test processes": benign_test}
    comparison = {g: {"n": int(m.sum()), "sigma_share": rate(m, sigma_any),
                      "novel_share": rate(m, raw["novelty"]),
                      "mean_novelty_keys": float(raw["novelty"][m].mean()) if m.any() else None}
                  for g, m in groups.items()}
    benign_root_child = benign_test & np.array([p < 0 or name(procs["image"].iloc[p]) in roots for p in parent])
    kinds = {}
    for a in attacks.values():
        for b in a["breaks"][1:]:
            kinds[b["parent_kind"]] = kinds.get(b["parent_kind"], 0) + 1
    report = {"attacks": attacks, "comparison": comparison, "later_break_parent_kinds": kinds,
              "benign_test_new_lineage_share": float(benign_root_child.sum() / benign_test.sum())}
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


# REPORT ------

def write_markdown(r):
    """Write the per-attack component counts, the breaks and the evidence comparison."""
    lines = [
        "# Lineage breaks in the ATLASv2 attacks", "",
        "Labeled observable attack process creations joined by their recorded parent links (Sysmon GUID, or the "
        "live process with the parent pid when Sysmon logged the zero GUID). A break is an attack process whose "
        "parent is not an earlier attack process; each break starts a new connected component. Break 1 is the "
        "foothold. No log is changed.", "",
        "Most later breaks are processes REAPr labels through data flow (files and sockets the attack touched), "
        "whose own parents started before the capture: audio, Office, licensing and task hosts. The processes "
        "the attacker actually spawns (browser plug-in, cmd, payload) are linked by Sysmon's own GUIDs.", "",
        "| Attack | Attack processes (without conhost) | conhost.exe left out | Components |", "|---|---|---|---|"]
    for cap, a in r["attacks"].items():
        lines.append(f"| {cap} | {a['processes']} | {a['console_hosts']} | {a['components']} |")
    lines += ["", "## How later breaks start (all attacks, breaks after the foothold)", "",
              "| Parent of the breaking process | Breaks |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in sorted(r["later_break_parent_kinds"].items(), key=lambda x: -x[1])]
    lines += ["", "## Is a break conspicuous? Evidence on the process that starts it", "",
              "| Group | Processes | Any Sigma rule | Any novelty key | Mean novelty keys (0-3) |",
              "|---|---|---|---|---|"]
    for g, c in r["comparison"].items():
        lines.append(f"| {g} | {c['n']} | {c['sigma_share']:.3f} | {c['novel_share']:.3f} | "
                     f"{c['mean_novelty_keys']:.2f} |")
    lines += ["", f"For scale: {r['benign_test_new_lineage_share']:.3f} of benign test process creations also "
              "start a new lineage (parent is a root or was started before the stream), so starting a new "
              "lineage is not unusual by itself; only the evidence on the new process can make it stand out.",
              "", "Sysmon in ATLASv2 records only process creation and termination (EID 1, 5), so scheduled task, "
              "WMI and service creation show up only through the parent image and the child's command line "
              "and Sigma matches, not as their own events.", "",
              "## Every break", ""]
    for cap, a in r["attacks"].items():
        lines += [f"### {cap}", "",
                  "| # | +s | Process | Sysmon ParentImage | Parent pid | How | Sigma | Novelty keys |",
                  "|---|---|---|---|---|---|---|---|"]
        for i, b in enumerate(a["breaks"], 1):
            sig = "; ".join(b["sigma"]) or "-"
            lines.append(f"| {i} | {b['time_from_first_s']:.0f} | {b['image']} | {b['sysmon_parent_image']} | "
                         f"{b['parent_pid']} | {b['parent_kind']} | {sig} | {b['novelty_keys']} |")
        lines.append("")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
