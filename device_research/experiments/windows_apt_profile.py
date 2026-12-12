"""Profiles Windows-APT 2025 in the shared event shape: scenarios, process creations, labels, executables.

No detector runs here. The question is whether the dataset can carry the adaptive-attacker evaluation.
"""

import json

import pandas as pd

from device_research.loaders import windows_apt
from device_research.settings import REPO_ROOT


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "windows_apt_profile.json"
MD_FILE = RESULTS_DIR / "windows_apt_profile.md"
# Image folders that ship with Windows or installed software, vs anything else (dropped or staged)
BUILT_IN_PREFIXES = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\microsoft.net\\",
                     "c:\\program files", "c:\\programdata\\microsoft\\windows defender\\platform\\")
TOP = 25


# CLASSIFY ------

def image_class(image):
    """Return built_in (System32, SysWOW64, .NET, Program Files, Defender platform), windows_other, or dropped."""
    p = (image or "").lower()
    if p.startswith(BUILT_IN_PREFIXES):
        return "built_in"
    if p.startswith("c:\\windows\\") and not p.startswith("c:\\windows\\temp\\"):
        return "windows_other"
    return "dropped"


# PROFILE ------

def profile():
    """Return the profile as a dict."""
    ev = windows_apt.load_events()
    manifest = windows_apt.read_manifest()
    procs = windows_apt.process_creations(ev).copy()
    procs["image_lc"] = procs["image"].str.lower()
    procs["class"] = procs["image_lc"].map(image_class)
    procs["parent_name"] = procs["parent_image"].str.lower().str.rsplit("\\", n=1).str[-1]
    first_seen = procs.groupby("image_lc")["timestamp"].min()

    hosts = ev.groupby("host")["timestamp"].agg(["min", "max", "count"])
    strong = procs[procs["label"] == "attack"]
    by_class = procs.groupby("class").agg(processes=("image_lc", "size"), images=("image_lc", "nunique"))
    dropped = procs[procs["class"] == "dropped"]["image_lc"].value_counts()
    return {
        "rows": len(ev),
        "periods": int(ev["capture_id"].nunique()),
        "time_range": [str(ev["timestamp"].min()), str(ev["timestamp"].max())],
        "hosts": {h: {"first": str(r["min"]), "last": str(r["max"]), "rows": int(r["count"])}
                  for h, r in hosts.iterrows()},
        "rows_by_channel": ev["channel"].fillna("none (Wazuh syscheck or manager)").value_counts().to_dict(),
        "scenarios_in_manifest": len(manifest),
        "scenario_names": dict(zip(manifest["Scenario_ID"], manifest["Scenario_Name"])),
        "eid1": {
            "rows": len(procs),
            "with_command_line": int(procs["command_line"].notna().sum()),
            "with_parent_image": int(procs["parent_image"].notna().sum()),
            "with_process_guid": int(procs["process_guid"].notna().sum()),
            "with_mitre_tag": int(procs["mitre_ids"].notna().sum()),
            "by_host": procs["host"].value_counts().to_dict(),
            "wazuh_rule_levels": {str(k): int(v) for k, v in procs["wazuh_rule_level"].value_counts().sort_index().items()},
            "top_rules": procs["wazuh_rule"].value_counts().head(10).to_dict(),
            "labels": procs["label"].value_counts().to_dict(),
            "attribution": procs["attribution"].fillna("none").value_counts().to_dict(),
            "scenarios_any": int(procs["scenario_id"].nunique()),
            "scenarios_strong": strong["scenario_id"].value_counts().to_dict(),
            "top_parents": procs["parent_name"].value_counts().head(10).to_dict(),
            "unique_images": int(procs["image_lc"].nunique()),
            "image_classes": {c: {k: int(v) for k, v in r.items()} for c, r in by_class.iterrows()},
            "dropped_images": {img: {"processes": int(n), "first_seen": str(first_seen[img])}
                               for img, n in dropped.head(TOP).items()},
            "top_images": procs["image_lc"].value_counts().head(TOP).to_dict(),
        },
        "labels_all_rows": ev["label"].value_counts().to_dict(),
        "derived_label_all_rows": ev["derived_label"].fillna("none").value_counts().to_dict(),
    }


# REPORT ------

def write_markdown(p):
    """Write the profile as Markdown."""
    e = p["eid1"]
    cls = e["image_classes"]
    lines = [
        "# Windows-APT 2025: dataset profile", "",
        f"{p['rows']} rows in {p['periods']} per-period CSVs, {p['time_range'][0][:10]} to {p['time_range'][1][:10]}. "
        f"{p['scenarios_in_manifest']} scenarios in the manifest. No detector was run.", "",
        "## What a row is", "",
        "Every row is a Wazuh alert: an event that fired a Wazuh rule (Sysmon, Security, System, Application "
        "channels) or a Wazuh file integrity (syscheck) record. Events that fired no rule are not in the release. "
        "So there is no complete benign stream per host, and benign-rate calibration (alert budgets per host-week, "
        "first-seen novelty) cannot be done the way it is on ATLASv2.", "",
        "| Host (Wazuh agent) | Rows | First | Last |", "|---|---|---|---|",
    ]
    for h, r in p["hosts"].items():
        lines.append(f"| {h} | {r['rows']} | {r['first'][:19]} | {r['last'][:19]} |")
    lines += ["", "`Maryam` is the Wazuh manager, not an attack endpoint (release README).", "",
              "| Channel | Rows |", "|---|---|"]
    lines += [f"| {c.strip() or 'empty'} | {n} |" for c, n in p["rows_by_channel"].items()]
    lines += [
        "", "## Sysmon EID 1 (process creation)", "",
        f"{e['rows']} rows. Command line on {e['with_command_line']}, parent image on {e['with_parent_image']}, "
        f"process GUID on {e['with_process_guid']}, a Wazuh MITRE tag on {e['with_mitre_tag']}. Paths and command "
        "lines are JSON-escaped in the export; the loader unescapes them. Timestamps come from the Windows "
        "systemTime (the eventdata utcTime column is damaged in about half the rows).", "",
        "| Host | EID 1 rows |", "|---|---|"]
    lines += [f"| {h} | {n} |" for h, n in e["by_host"].items()]
    lines += ["", "Top parents: " + ", ".join(f"{k} ({v})" for k, v in e["top_parents"].items()) + ". "
              "`splunkd.exe` and `caldera-agent3.exe` are the Caldera agent under a masquerading name.", "",
              "Wazuh rule levels on EID 1: " + ", ".join(f"{k}: {v}" for k, v in e["wazuh_rule_levels"].items()) + "."]
    lines += [
        "", "## How attacks are labeled", "",
        "There is no per-event ground truth. Two signals exist:",
        "- the Wazuh rule's MITRE technique tag on each alert (detector output, not a label);",
        "- the v4 supplement's derived `Scenario_ID` per row, computed from those MITRE tags plus episode "
        "context, with an attribution strength. The supplement warns that using it with technique features is "
        "circular.", "",
        "The loader sets `label` to `attack` for UNIQUE-MATCH or NARROWED attribution, `attack_weak` for "
        "SHARED-WEAK and `unlabeled` otherwise, with `attack_name` = scenario id. No row is known benign.", "",
        "| EID 1 attribution | Rows |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in e["attribution"].items()]
    lines += ["", f"EID 1 rows map to {e['scenarios_any']} scenarios at any strength; with strong attribution: "
              + ", ".join(f"{k} ({v})" for k, v in e["scenarios_strong"].items()) + "."]
    lines += [
        "", "## Never-seen executables or built-in tools", "",
        f"{e['unique_images']} distinct images across all EID 1 rows.", "",
        "| Image class | Processes | Distinct images |", "|---|---|---|"]
    for c in ("built_in", "windows_other", "dropped"):
        if c in cls:
            lines.append(f"| {c} | {cls[c]['processes']} | {cls[c]['images']} |")
    lines += ["", "built_in: System32, SysWOW64, .NET Framework, Program Files, Defender platform. dropped: anything under Users, "
              "Temp or Windows\\Temp, or elsewhere outside Windows.", "",
              "| Dropped image | Processes | First seen |", "|---|---|---|"]
    lines += [f"| `{img}` | {r['processes']} | {r['first_seen'][:19]} |" for img, r in e["dropped_images"].items()]
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


# MAIN ------

def main():
    """Profile the dataset and write JSON and Markdown."""
    p = profile()
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(p, indent=1, default=str), encoding="utf-8")
    write_markdown(p)
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
