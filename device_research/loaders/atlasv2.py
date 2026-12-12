"""Reads ATLASv2 Sysmon logs into one event shape with REAPr labels, cached as Parquet."""

import argparse
import re
import xml.etree.ElementTree as ET

import pandas as pd

from device_research.settings import data_dir, load_config


# SETTINGS ------

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
FILETIME_EPOCH_OFFSET_S = 11644473600
FILETIME_TICKS_PER_S = 10_000_000

# Extra Sysmon EID 1 fields kept for Sigma rules (Sysmon name: column name)
SIGMA_EXTRA_FIELDS = {
    "OriginalFileName": "original_file_name",
    "Description": "description",
    "Product": "product",
    "Company": "company",
    "FileVersion": "file_version",
    "Hashes": "hashes",
    "CurrentDirectory": "current_directory",
    "LogonId": "logon_id",
    "ParentUser": "parent_user",
    "TerminalSessionId": "terminal_session_id",
}

COLUMNS = [
    "timestamp", "host", "capture_id", "stream_type", "split", "record_id", "event_id",
    "image", "pid", "process_guid", "parent_image", "parent_pid", "parent_process_guid", "command_line",
    "parent_command_line", "user", "integrity_level", "label", "attack_name", "security_gt",
] + list(SIGMA_EXTRA_FIELDS.values())
LABEL_COLUMNS = [
    "capture_id", "host", "attack_name", "pid", "image", "start", "status", "process_guid",
]
DEDUP_KEY = ["host", "capture_id", "record_id"]


def cfg():
    """Return the atlasv2 section of config/research.yaml."""
    return load_config()["atlasv2"]


# PATHS ------

def extracted_root():
    """Return the extracted ATLASv2 folder."""
    return data_dir() / cfg()["extracted_dir"]


def reapr_root():
    """Return the REAPr atlasv2 folder."""
    return data_dir() / cfg()["reapr_dir"]


def cache_root():
    """Return the Parquet cache folder."""
    return data_dir() / cfg()["cache_dir"]


def sysmon_attack_file(host, attack):
    """Return the Sysmon XML for one attack capture."""
    return extracted_root() / f"data/attack/{host}/sysmon/sysmon-{host}-{attack}.xml"


def sysmon_benign_file(host, number):
    """Return one cumulative benign Sysmon export."""
    return extracted_root() / f"data/benign/{host}/sysmon/sysmon-{host}-benign-{number}.xml"


def security_attack_file(host, attack):
    """Return the Security XML for one attack capture."""
    return extracted_root() / f"data/attack/{host}/msft-security/msft-security-{host}-{attack}.xml"


def security_gt_file(host, attack):
    """Return the ATLASv2 Security groundtruth record id list."""
    return extracted_root() / f"data/attack/{host}/msft-security/groundtruth/{host}_{attack}"


def reapr_file(host, attack):
    """Return the REAPr process labels for one attack capture."""
    return reapr_root() / f"{host}-{attack}.labels"


# XML PARSING ------

def iter_xml_events(source):
    """Yield (event_id, system_time, record_id, data) for each Windows event in an XML export."""
    for _, el in ET.iterparse(source, events=("end",)):
        if el.tag != NS + "Event":
            continue
        system = el.find(NS + "System")
        data = {}
        event_data = el.find(NS + "EventData")
        if event_data is not None:
            for d in event_data.findall(NS + "Data"):
                data[d.get("Name")] = d.text
        yield (
            int(system.findtext(NS + "EventID")),
            system.find(NS + "TimeCreated").get("SystemTime"),
            int(system.findtext(NS + "EventRecordID")),
            data,
        )
        el.clear()


def parse_pid(value):
    """Parse a decimal or 0x hex pid, or return None."""
    if value is None or not value.strip():
        return None
    value = value.strip()
    return int(value, 16) if value.lower().startswith("0x") else int(value)


def norm_image(value):
    """Lowercase an image path for matching."""
    return (value or "").strip().lower()


def sysmon_rows(source, host, capture_id, stream_type):
    """Parse one Sysmon XML export into event rows."""
    rows = []
    for event_id, system_time, record_id, d in iter_xml_events(source):
        rows.append({
            "timestamp": system_time,
            "host": host,
            "capture_id": capture_id,
            "stream_type": stream_type,
            "record_id": record_id,
            "event_id": event_id,
            "image": d.get("Image"),
            "pid": parse_pid(d.get("ProcessId")),
            "process_guid": d.get("ProcessGuid"),
            "parent_image": d.get("ParentImage"),
            "parent_pid": parse_pid(d.get("ParentProcessId")),
            "parent_process_guid": d.get("ParentProcessGuid"),
            "command_line": d.get("CommandLine"),
            "parent_command_line": d.get("ParentCommandLine"),
            "user": d.get("User"),
            "integrity_level": d.get("IntegrityLevel"),
            **{col: d.get(name) for name, col in SIGMA_EXTRA_FIELDS.items()},
        })
    return rows


# STREAM SHAPING ------

def to_frame(rows):
    """Build a typed event frame from parsed rows."""
    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, format="ISO8601")
    for col in ("pid", "parent_pid"):
        df[col] = df[col].astype("Int64")
    return df


def dedup(df):
    """Drop repeated events on (host, capture_id, record_id), keeping the first, and sort by time."""
    df = df.drop_duplicates(subset=DEDUP_KEY, keep="first")
    return df.sort_values(["timestamp", "record_id"], kind="stable").reset_index(drop=True)


def assign_split(timestamps, split_cfg):
    """Map UTC timestamps to train, calibrate, test or unused from inclusive date ranges."""
    dates = timestamps.dt.tz_convert("UTC").dt.strftime("%Y-%m-%d")
    out = pd.Series("unused", index=timestamps.index)
    for name, (first, last) in split_cfg.items():
        out[(dates >= first) & (dates <= last)] = name
    return out


# LABELS ------

def as_bool(mask):
    """Turn a nullable boolean mask into a plain one, with missing as False."""
    return mask.fillna(False).astype(bool)


def decode_cb_guid(guid):
    """Return (pid, start_utc) from a Carbon Black process GUID."""
    parts = guid.strip().split("-")
    pid = int(parts[2], 16)
    start_s = int(parts[4], 16) / FILETIME_TICKS_PER_S - FILETIME_EPOCH_OFFSET_S
    return pid, pd.Timestamp(start_s, unit="s", tz="UTC")


def read_reapr(path):
    """Return REAPr attack processes as dicts of pid, image and start (process_id column ignored)."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines()[1:]:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 5 or parts[4] != "attack":
            continue
        pid, start = decode_cb_guid(parts[3])
        out.append({"pid": pid, "image": norm_image(parts[1]), "start": start})
    return out


def security_gt_processes(host, attack):
    """Return the (pid, image) pairs touched by ATLASv2 Security groundtruth events."""
    gt_ids = {int(x) for x in re.findall(r"\d+", security_gt_file(host, attack).read_text())}
    procs = set()
    for _, _, record_id, d in iter_xml_events(security_attack_file(host, attack)):
        if record_id not in gt_ids:
            continue
        for pid_key, image_key in (("NewProcessId", "NewProcessName"), ("ProcessId", "ProcessName")):
            pid, image = parse_pid(d.get(pid_key)), norm_image(d.get(image_key))
            if pid is not None and image:
                procs.add((pid, image))
    return procs


def apply_labels(df, labels, attack_name, tolerance_s):
    """Label attack events by REAPr process; return (events, per-process label rows)."""
    df = df.copy()
    df["label"] = "benign"
    df["attack_name"] = None
    image_lc = df["image"].map(norm_image)
    creates = df[df["event_id"] == 1]
    created_guids = set(creates["process_guid"].dropna())
    tol = pd.Timedelta(seconds=tolerance_s)
    label_rows = []
    for lab in labels:
        hit = creates[as_bool((creates["pid"] == lab["pid"]) & (image_lc[creates.index] == lab["image"])
                              & ((creates["timestamp"] - lab["start"]).abs() <= tol))]
        if len(hit):
            guid, status = hit.iloc[0]["process_guid"], "observable"
            mask = df["process_guid"] == guid
            df.loc[mask, "label"] = "attack"
        else:
            # started before the capture: no EID 1, but later events of the same process can still appear
            status = "unobservable"
            mask = as_bool((df["pid"] == lab["pid"]) & (image_lc == lab["image"])
                           & ~df["process_guid"].isin(created_guids) & (df["timestamp"] >= lab["start"]))
            df.loc[mask & (df["label"] == "benign"), "label"] = "unobservable"
            guids = df.loc[mask, "process_guid"].dropna()
            guid = guids.iloc[0] if len(guids) else None
        df.loc[mask, "attack_name"] = attack_name
        label_rows.append({"pid": lab["pid"], "image": lab["image"], "start": lab["start"],
                           "status": status, "process_guid": guid})
    return df, label_rows


def mark_security_gt(df, procs):
    """Flag events whose (pid, image) appears in the Security groundtruth cross-check set."""
    keys = list(zip(df["pid"].fillna(-1).astype(int), df["image"].map(norm_image)))
    return pd.Series([k in procs for k in keys], index=df.index)


# FIRST MALICIOUS ACTION ------

WFP_CONNECTION_EIDS = {5152, 5156, 5157}


def read_seeds(host, attack):
    """Return the REAPr root-cause seed endpoints of one capture as (ip, port) pairs."""
    path = reapr_root() / f"{host}-{attack}.seeds"
    out = []
    for line in path.read_text(encoding="utf-8").splitlines()[1:]:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 4 and parts[3] == "root_cause" and ":" in parts[2]:
            ip, port = parts[2].rsplit(":", 1)
            out.append((ip, port))
    return out


def is_attacker_endpoint(ip, port, seeds, fa_cfg):
    """True for an attacker-only IP on any port, or a root-cause seed endpoint on the lab network."""
    if ip in fa_cfg["attacker_ips"]:
        return True
    return (ip, port) in seeds and any(ip.startswith(prefix) for prefix in fa_cfg["lab_prefixes"])


def first_malicious_action(host, attack):
    """Return (time, ip:port, image) of the first Security WFP connection to attacker infrastructure, or None."""
    fa_cfg = cfg()["first_action"]
    seeds = read_seeds(host, attack)
    first = None
    for event_id, system_time, _, d in iter_xml_events(security_attack_file(host, attack)):
        if event_id not in WFP_CONNECTION_EIDS:
            continue
        # either end can be the remote one, depending on direction, so check both
        for ip, port in ((d.get("DestAddress"), d.get("DestPort")), (d.get("SourceAddress"), d.get("SourcePort"))):
            if is_attacker_endpoint(ip, port, seeds, fa_cfg):
                ts = pd.Timestamp(system_time)
                if first is None or ts < first[0]:
                    first = (ts, f"{ip}:{port}", d.get("Application"))
    return first


def build_first_actions():
    """Scan every attack capture's Security log once and cache the first malicious action."""
    rows = []
    for capture_id in capture_ids():
        host, name = capture_id.split("-", 1)
        if name == "benign":
            continue
        found = first_malicious_action(host, name)
        rows.append({"capture_id": capture_id, "first_action": found[0] if found else pd.NaT,
                     "endpoint": found[1] if found else None, "application": found[2] if found else None})
        print(f"{capture_id}: first malicious action {rows[-1]['first_action']} {rows[-1]['endpoint']}")
    pd.DataFrame(rows).to_parquet(first_action_path(), index=False)


def load_first_actions():
    """Read the cached first malicious action per capture, building it on first use."""
    if not first_action_path().exists():
        build_first_actions()
    return pd.read_parquet(first_action_path())


# STREAM BUILDERS ------

def build_benign(host):
    """Build the deduplicated benign stream for one host."""
    c = cfg()
    rows = []
    for number in c["benign_files"][host]:
        rows += sysmon_rows(sysmon_benign_file(host, number), host, f"{host}-benign", "benign")
    df = dedup(to_frame(rows))
    df["split"] = assign_split(df["timestamp"], c["split"])
    df["label"] = "benign"
    df["attack_name"] = None
    df["security_gt"] = False
    return df[COLUMNS], []


def build_attack(host, attack):
    """Build one labeled attack capture stream."""
    c = cfg()
    capture_id = f"{host}-{attack}"
    df = dedup(to_frame(sysmon_rows(sysmon_attack_file(host, attack), host, capture_id, "attack")))
    df["split"] = "test"
    df, label_rows = apply_labels(df, read_reapr(reapr_file(host, attack)), capture_id,
                                  c["start_match_tolerance_s"])
    df["security_gt"] = mark_security_gt(df, security_gt_processes(host, attack))
    for r in label_rows:
        r.update({"capture_id": capture_id, "host": host, "attack_name": capture_id})
    return df[COLUMNS], label_rows


# CACHE ------

def capture_ids():
    """Return every capture id: one benign stream per host, then the attack captures."""
    c = cfg()
    ids = [f"{h}-benign" for h in c["hosts"]]
    ids += [f"{h}-{a}" for h in c["hosts"] for a in c["attacks"][h]]
    return ids


def stream_path(capture_id):
    """Return the cache file for one capture."""
    return cache_root() / f"{capture_id}.parquet"


def labels_path():
    """Return the cache file for process-level labels."""
    return cache_root() / "labels.parquet"


def first_action_path():
    """Return the cache file for the first malicious action per attack capture."""
    return cache_root() / "first_action.parquet"


def build_cache(force=False):
    """Parse every stream once and write it to the Parquet cache."""
    cached = labels_path().exists() and all(stream_path(c).exists() for c in capture_ids())
    if cached and not force:
        print(f"cache up to date in {cache_root()}")
        return
    cache_root().mkdir(parents=True, exist_ok=True)
    all_labels = []
    for capture_id in capture_ids():
        host, name = capture_id.split("-", 1)
        df, label_rows = build_benign(host) if name == "benign" else build_attack(host, name)
        df.to_parquet(stream_path(capture_id), index=False)
        all_labels += label_rows
        print(f"{capture_id}: {len(df)} events, {len(label_rows)} labeled processes")
    pd.DataFrame(all_labels)[LABEL_COLUMNS].to_parquet(labels_path(), index=False)


def load_stream(capture_id):
    """Read one cached capture stream."""
    return pd.read_parquet(stream_path(capture_id))


def load_labels():
    """Read the cached process-level REAPr labels."""
    return pd.read_parquet(labels_path())


# MAIN ------

def main():
    """Build the ATLASv2 Parquet cache and the first malicious action per capture."""
    parser = argparse.ArgumentParser(description="Build the ATLASv2 Parquet cache under DATA_DIR")
    parser.add_argument("--force", action="store_true", help="rebuild even if cached")
    force = parser.parse_args().force
    build_cache(force=force)
    if force or not first_action_path().exists():
        build_first_actions()


if __name__ == "__main__":
    main()
