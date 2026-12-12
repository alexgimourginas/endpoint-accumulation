"""Reads Windows-APT 2025 (Mozaffari et al., Data in Brief 2026) into the ATLASv2 event shape, cached as Parquet.

The release is a Wazuh (Elasticsearch) export: every row is an event that fired a Wazuh rule, from Sysmon,
Security, System and Application channels plus Wazuh file integrity (syscheck) records. Events that fired no
rule are not in the release, so there is no complete benign stream. Rows carry Wazuh's MITRE technique tags,
and the v4 supplement adds a derived per-row scenario mapping with an attribution strength.
"""

import argparse
import zipfile
from pathlib import Path

import pandas as pd

from device_research.loaders.atlasv2 import COLUMNS
from device_research.settings import data_dir, load_config


# SETTINGS ------

P = "_source."
EVENTDATA = P + "data.win.eventdata."
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
NOT_LOGS = {"combined.csv", "scenario_manifest.csv", "validation_summary.csv"}
STRONG = {"UNIQUE-MATCH", "NARROWED"}

# event shape column: Wazuh column
FIELDS = {
    "image": EVENTDATA + "image",
    "process_guid": EVENTDATA + "processGuid",
    "parent_image": EVENTDATA + "parentImage",
    "command_line": EVENTDATA + "commandLine",
    "parent_command_line": EVENTDATA + "parentCommandLine",
    "user": EVENTDATA + "user",
    "integrity_level": EVENTDATA + "integrityLevel",
    "original_file_name": EVENTDATA + "originalFileName",
    "description": EVENTDATA + "description",
    "product": EVENTDATA + "product",
    "company": EVENTDATA + "company",
    "file_version": EVENTDATA + "fileVersion",
    "hashes": EVENTDATA + "hashes",
    "current_directory": EVENTDATA + "currentDirectory",
    "logon_id": EVENTDATA + "logonId",
    "parent_user": EVENTDATA + "parentUser",
    "terminal_session_id": EVENTDATA + "terminalSessionId",
}
EXTRA_COLUMNS = ["channel", "source_csv", "row_index", "wazuh_rule_id", "wazuh_rule_level", "wazuh_rule",
                 "mitre_ids", "scenario_id", "scenario_name", "attribution", "derived_label"]


def cfg():
    """Return the windows_apt section of config/research.yaml."""
    return load_config()["windows_apt"]


# PATHS ------

def zip_path():
    """Return the release zip."""
    return data_dir() / cfg()["zip"]


def release_root():
    """Return the extracted release folder."""
    return data_dir() / cfg()["extracted_dir"] / cfg()["release_folder"]


def cache_path():
    """Return the Parquet cache of the event-shaped rows."""
    return data_dir() / cfg()["cache_dir"] / "events.parquet"


# EXTRACTION ------

def extract():
    """Unzip the release once into its own folder, refusing members that would land outside it."""
    if release_root().exists():
        return
    dest = (data_dir() / cfg()["extracted_dir"]).resolve()
    with zipfile.ZipFile(zip_path()) as z:
        for name in z.namelist():
            if not (dest / name).resolve().is_relative_to(dest):
                raise ValueError(f"zip member escapes the extract folder: {name}")
        z.extractall(dest)


# PARSING ------

def unescape(series):
    """Undo the export's JSON and HTML escaping in paths and command lines."""
    return (series.str.replace("\\\\", "\\", regex=False).str.replace('\\"', '"', regex=False)
            .str.replace("&amp;", "&", regex=False).str.replace("&quot;", '"', regex=False))


def blank_to_none(series):
    """Return the strings with empty or whitespace-only values as None."""
    s = series.where(series.notna(), None)
    return s.map(lambda v: None if v is None or not str(v).strip() else v)


def parse_pid(series):
    """Parse decimal or 0x hex process ids, missing as <NA>."""
    def one(v):
        v = (v or "").strip()
        if not v:
            return None
        return int(v, 16) if v.lower().startswith("0x") else int(v) if v.isdigit() else None
    return series.map(one).astype("Int64")


def event_times(df):
    """Return UTC times: the Windows systemTime when present, else Wazuh's @timestamp.

    The eventdata utcTime column is damaged in about half the rows (minutes and seconds only), so it is not used.
    """
    st = pd.to_datetime(df[P + "data.win.system.systemTime"], utc=True, errors="coerce", format="ISO8601")
    at = pd.to_datetime(df[P + "@timestamp"], utc=True, errors="coerce", format="%b %d, %Y @ %H:%M:%S.%f")
    return st.fillna(at)


def read_logs():
    """Return every per-period log row with its file name and row index (combined.csv repeats them)."""
    frames = []
    for path in sorted(release_root().glob("*.csv")):
        if path.name in NOT_LOGS:
            continue
        df = pd.read_csv(path, dtype=str, keep_default_na=False, low_memory=False)
        df["Source_CSV"] = path.name
        df["Row_Index"] = range(len(df))
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def read_mapping():
    """Return the v4 row-level scenario mapping."""
    path = release_root() / "scenario_mapping_supplement" / "log_to_scenario_mapping.csv"
    m = pd.read_csv(path, dtype=str, keep_default_na=False, low_memory=False, encoding="utf-8-sig")
    m["Row_Index"] = m["Row_Index"].astype(int)
    return m


def read_manifest():
    """Return scenario metadata (id, name, groups, tactics, techniques, expected artifacts)."""
    m = pd.read_csv(release_root() / "scenario_manifest.csv", dtype=str, keep_default_na=False)
    return m.rename(columns={"Scenrario_ID": "Scenario_ID", "Simiulated Tactics": "Simulated_Tactics",
                             "Simulated Techniques": "Simulated_Techniques"})


def to_events(raw, mapping):
    """Map Wazuh rows into the ATLASv2 event shape plus Wazuh and scenario columns."""
    df = raw.merge(mapping, on=["Source_CSV", "Row_Index"], how="left")
    out = pd.DataFrame(index=df.index)
    out["timestamp"] = event_times(df)
    out["host"] = df[P + "agent.name"]
    out["capture_id"] = df["Source_CSV"].str.removesuffix(".csv")
    out["stream_type"] = "wazuh_alerts"
    out["split"] = None
    out["record_id"] = pd.to_numeric(df[P + "data.win.system.eventRecordID"], errors="coerce").astype("Int64")
    out["event_id"] = pd.to_numeric(df[P + "data.win.system.eventID"], errors="coerce").astype("Int64")
    for col, src in FIELDS.items():
        out[col] = blank_to_none(df[src])
    for col in ("image", "parent_image", "command_line", "parent_command_line", "current_directory"):
        out[col] = unescape(out[col])
    out["pid"] = parse_pid(df[EVENTDATA + "processId"])
    out["parent_pid"] = parse_pid(df[EVENTDATA + "parentProcessId"])
    attribution = df["Attribution_Strength"].fillna("")
    out["label"] = "unlabeled"
    out.loc[attribution == "SHARED-WEAK", "label"] = "attack_weak"
    out.loc[attribution.isin(STRONG), "label"] = "attack"
    out["attack_name"] = blank_to_none(df["Scenario_ID"])
    out["security_gt"] = False
    out["channel"] = blank_to_none(df[P + "data.win.system.channel"])
    out["source_csv"] = df["Source_CSV"]
    out["row_index"] = df["Row_Index"]
    out["wazuh_rule_id"] = df[P + "rule.id"]
    out["wazuh_rule_level"] = pd.to_numeric(df[P + "rule.level"], errors="coerce").astype("Int64")
    out["wazuh_rule"] = df[P + "rule.description"]
    out["mitre_ids"] = blank_to_none(df[P + "rule.mitre.id"])
    out["scenario_id"] = blank_to_none(df["Scenario_ID"])
    out["scenario_name"] = blank_to_none(df["Scenario_Name"])
    out["attribution"] = blank_to_none(df["Attribution_Strength"])
    out["derived_label"] = blank_to_none(df["Derived_Label"])
    return out[COLUMNS + EXTRA_COLUMNS].sort_values(["timestamp", "source_csv", "row_index"], kind="stable")


def process_creations(events):
    """Return Sysmon EID 1 rows only."""
    return events[(events["channel"] == SYSMON_CHANNEL) & (events["event_id"] == 1)]


# CACHE ------

def build_cache(force=False):
    """Extract the release if needed and write the event-shaped rows to Parquet."""
    if cache_path().exists() and not force:
        print(f"cache up to date in {cache_path()}")
        return
    extract()
    events = to_events(read_logs(), read_mapping())
    cache_path().parent.mkdir(parents=True, exist_ok=True)
    events.to_parquet(cache_path(), index=False)
    print(f"{len(events)} rows, {len(process_creations(events))} Sysmon process creations")


def load_events():
    """Read the cached event-shaped rows, building them on first use."""
    if not cache_path().exists():
        build_cache()
    return pd.read_parquet(cache_path())


# MAIN ------

def main():
    """Build the Windows-APT 2025 Parquet cache."""
    parser = argparse.ArgumentParser(description="Build the Windows-APT 2025 Parquet cache under DATA_DIR")
    parser.add_argument("--force", action="store_true", help="rebuild even if cached")
    build_cache(force=parser.parse_args().force)


if __name__ == "__main__":
    main()
