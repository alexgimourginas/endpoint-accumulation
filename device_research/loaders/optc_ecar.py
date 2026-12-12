"""Parses the corrected OpTC eCAR host files into the shared event shape, cached as Parquet.

Each host-day file (gzipped eCAR JSON lines) yields:
- process events: PROCESS CREATE as event_id 1 and TERMINATE as event_id 5, in the ATLASv2 columns, with
  objectID as process_guid and actorID (the creating process) as parent_process_guid;
- per new process, counts of its own file, flow, registry, module, thread, process-open and task actions in
  the first `feature_window_s` seconds after creation (features for the autoencoder);
- network flows aggregated per (process, direction, src_ip, dest_ip, dest_port, protocol);
- event counts per (object, action).
Labels come from the corrected ground truth of the Inria GitLab: one malicious (host, pid, start, end) per line.
"""

import argparse
import gzip
import json
import re
from datetime import datetime
from collections import Counter, defaultdict
from multiprocessing import Pool

import numpy as np
import pandas as pd

from device_research.loaders.atlasv2 import COLUMNS
from device_research.settings import data_dir, load_config


# SETTINGS ------

DEVICE_PREFIX = re.compile(r"^\\device\\harddiskvolume\d+\\", re.I)
SYSTEMROOT_PREFIX = re.compile(r"^\\systemroot\\", re.I)
NT_PREFIX = re.compile(r"^\\\?\?\\", re.I)
FILE_RE = re.compile(r"sysclient(\d+)\.json\.gz$", re.I)
# (object, action) -> per-process count feature
COUNT_FEATURES = {
    ("FILE", "READ"): "file_read", ("FILE", "WRITE"): "file_write", ("FILE", "CREATE"): "file_create",
    ("FILE", "MODIFY"): "file_modify", ("FILE", "DELETE"): "file_delete", ("FILE", "RENAME"): "file_rename",
    ("FLOW", "START"): "flow_start", ("FLOW", "MESSAGE"): "flow_message", ("FLOW", "OPEN"): "flow_open",
    ("REGISTRY", "EDIT"): "reg_edit", ("REGISTRY", "ADD"): "reg_add", ("REGISTRY", "REMOVE"): "reg_remove",
    ("MODULE", "LOAD"): "module_load", ("THREAD", "CREATE"): "thread_create",
    ("THREAD", "REMOTE_CREATE"): "thread_remote_create", ("PROCESS", "OPEN"): "process_open",
    ("PROCESS", "CREATE"): "process_create", ("TASK", "CREATE"): "task_create", ("TASK", "START"): "task_start",
    ("SHELL", "COMMAND"): "shell_command",
}
COUNT_COLUMNS = sorted(set(COUNT_FEATURES.values()))
EXTRA_COLUMNS = ["day", "object_id"] + COUNT_COLUMNS
FLOW_KEYS = ["actor_id", "direction", "src_ip", "dest_ip", "dest_port", "l4protocol"]


def cfg():
    """Return the optc section of config/research.yaml."""
    return load_config()["optc"]


def root():
    """Return the OpTC folder under DATA_DIR."""
    return data_dir() / cfg()["dir"]


def cache_root():
    """Return the OpTC Parquet cache folder."""
    return root() / "cache"


def host_name(number):
    """Return the stream name of a host number, e.g. 201 -> sysclient0201."""
    return f"sysclient{int(number):04d}"


# PARSING ------

def drive_path(path):
    """Turn \\Device\\HarddiskVolume1\\x, \\SystemRoot\\x and \\??\\C:\\x into C:\\ paths for Sigma path rules."""
    if not path:
        return None
    if DEVICE_PREFIX.match(path):
        return DEVICE_PREFIX.sub("C:\\\\", path)
    if SYSTEMROOT_PREFIX.match(path):
        return SYSTEMROOT_PREFIX.sub("C:\\\\Windows\\\\", path)
    if NT_PREFIX.match(path):
        return NT_PREFIX.sub("", path)
    return path


def to_int(value):
    """Return an int or None."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_host_day(args):
    """Parse one host-day file; return (process rows, flow rows, (object, action) counts)."""
    path, host, day, window_s = args
    procs, created, counts, types = [], {}, defaultdict(Counter), Counter()
    flows = {}
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            key = (e["object"], e["action"])
            types[key] += 1
            t = datetime.fromisoformat(e["timestamp"]).timestamp()
            actor = e.get("actorID")
            p = e.get("properties") or {}
            if key == ("PROCESS", "CREATE") or key == ("PROCESS", "TERMINATE"):
                obj = e.get("objectID")
                procs.append({
                    "t": t, "event_id": 1 if key[1] == "CREATE" else 5, "pid": to_int(e.get("pid")),
                    "parent_pid": to_int(e.get("ppid")), "process_guid": obj,
                    "parent_process_guid": actor if key[1] == "CREATE" else None,
                    "image": drive_path(p.get("image_path")), "parent_image": drive_path(p.get("parent_image_path")),
                    "command_line": p.get("command_line"), "user": p.get("user") or e.get("principal"),
                    "object_id": obj,
                })
                if key[1] == "CREATE":
                    created[obj] = t
            # actions of a process in its first window_s seconds
            start = created.get(actor)
            if start is not None and t - start <= window_s and key in COUNT_FEATURES:
                counts[actor][COUNT_FEATURES[key]] += 1
            if e["object"] == "FLOW" and key[1] in ("START", "OPEN"):
                fk = (actor, p.get("direction"), p.get("src_ip"), p.get("dest_ip"), p.get("dest_port"),
                      p.get("l4protocol"))
                rec = flows.get(fk)
                if rec is None:
                    flows[fk] = [t, t, 1, p.get("image_path"), e.get("pid")]
                else:
                    rec[0] = min(rec[0], t)
                    rec[1] = max(rec[1], t)
                    rec[2] += 1
    for r in procs:
        c = counts.get(r["object_id"], {}) if r["event_id"] == 1 else {}
        for col in COUNT_COLUMNS:
            r[col] = c.get(col, 0)
        r["host"] = host
        r["day"] = day
    flow_rows = [dict(zip(FLOW_KEYS, k), first_t=v[0], last_t=v[1], count=v[2], image=v[3], pid=v[4],
                      host=host, day=day) for k, v in flows.items()]
    return procs, flow_rows, {f"{o}:{a}": n for (o, a), n in types.items()}


# CACHE ------

def raw_files():
    """Return (path, host stream name, day) for every downloaded host-day file."""
    out = []
    for path in sorted((root() / "raw").glob("*/*.json.gz")):
        m = FILE_RE.search(path.name)
        out.append((path, host_name(m.group(1)), path.parent.name))
    return out


def finish_processes(df):
    """Order a host's process events, number them and fill the shared columns."""
    df = df.sort_values(["host", "t", "event_id"], kind="stable").reset_index(drop=True)
    df["record_id"] = df.groupby("host").cumcount()
    df["timestamp"] = pd.to_datetime(df["t"], unit="s", utc=True)
    df["capture_id"] = df["host"]
    df["stream_type"] = "host"
    df["split"] = None
    # parent command line and user from the parent's own create event, when it is in the data
    creates = df[df["event_id"] == 1].set_index("process_guid")
    creates = creates[~creates.index.duplicated()]
    df["parent_command_line"] = df["parent_process_guid"].map(creates["command_line"])
    df["parent_user"] = df["parent_process_guid"].map(creates["user"])
    for col in COLUMNS:
        if col not in df:
            df[col] = None
    df["label"] = "benign"
    df["security_gt"] = False
    return df[COLUMNS + EXTRA_COLUMNS + ["t"]]


def build_cache(workers=6, force=False):
    """Parse every downloaded file in parallel and write processes, flows and event counts."""
    out = cache_root()
    if (out / "processes.parquet").exists() and not force:
        print(f"cache up to date in {out}")
        return
    window = cfg()["feature_window_s"]
    jobs = [(str(p), h, d, window) for p, h, d in raw_files()]
    procs, flows, types = [], [], {}
    with Pool(workers) as pool:
        for (path, host, day, _), (pr, fl, ty) in zip(jobs, pool.imap(parse_host_day, jobs)):
            procs += pr
            flows += fl
            types[f"{host}/{day}"] = ty
            print(f"{host} {day}: {sum(ty.values())} events, {sum(1 for r in pr if r['event_id'] == 1)} "
                  "process creations", flush=True)
    out.mkdir(parents=True, exist_ok=True)
    finish_processes(pd.DataFrame(procs)).to_parquet(out / "processes.parquet", index=False)
    pd.DataFrame(flows).to_parquet(out / "flows.parquet", index=False)
    (out / "event_types.json").write_text(json.dumps(types, indent=1), encoding="utf-8")


# LATERAL FLOWS ------

def is_lateral_port(port, ccfg):
    """True for a lateral-movement port (config cross_host: fixed ports or the dynamic RPC range)."""
    p = to_int(port)
    if p is None:
        return False
    lo, hi = ccfg["dynamic_rpc"]
    return p in ccfg["ports"] or lo <= p <= hi


def parse_lateral(args):
    """Return every outbound FLOW START of one host-day to an internal address on a lateral-movement port."""
    path, host, ccfg, prefixes = args
    rows = []
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            if '"FLOW"' not in line or '"START"' not in line or "outbound" not in line:
                continue
            e = json.loads(line)
            p = e.get("properties") or {}
            dest = p.get("dest_ip") or ""
            if p.get("direction") != "outbound" or not dest.startswith(prefixes):
                continue
            if not is_lateral_port(p.get("dest_port"), ccfg):
                continue
            rows.append({"t": datetime.fromisoformat(e["timestamp"]).timestamp(), "host": host,
                         "actor_id": e.get("actorID"), "src_ip": p.get("src_ip"), "dest_ip": dest,
                         "dest_port": to_int(p.get("dest_port"))})
    return rows


def build_lateral(workers=6):
    """Extract individual lateral-port flows (the aggregated flows lose connection times) to lateral.parquet."""
    from score.device import config as device_config
    ccfg = device_config.load()["cross_host"]
    prefixes = tuple(cfg()["internal_prefixes"])
    jobs = [(str(p), h, ccfg, prefixes) for p, h, _ in raw_files()]
    rows = []
    with Pool(workers) as pool:
        for (_, host, _, _), r in zip(jobs, pool.imap(parse_lateral, jobs)):
            rows += r
    pd.DataFrame(rows).sort_values("t", kind="stable").to_parquet(cache_root() / "lateral.parquet", index=False)
    print(f"{len(rows)} lateral-port flows")


def load_lateral():
    """Return the individual lateral-port flows."""
    return pd.read_parquet(cache_root() / "lateral.parquet")


# LABELS ------

def ground_truth():
    """Return the corrected ground truth rows: scenario, host, pid, start and end (UTC seconds)."""
    rows = []
    gt_dir = root() / cfg()["labels_dir"]
    for sc in (1, 2, 3):
        path = gt_dir / f"ground_truth_corrected_sc{sc}_updated.csv"
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = [x.strip() for x in line.split(",")]
            if len(parts) < 4 or not parts[1].isdigit():
                continue
            m = re.search(r"sysclient(\d+)", parts[0], re.I)
            end = None if parts[3] == "Infinity" else pd.Timestamp(parts[3]).tz_convert("UTC").timestamp()
            rows.append({"scenario": f"sc{sc}", "host": host_name(m.group(1)) if m else parts[0].lower(),
                         "pid": int(parts[1]), "start": pd.Timestamp(parts[2]).tz_convert("UTC").timestamp(),
                         "end": end})
    return pd.DataFrame(rows)


def apply_labels(df, gt, tolerance_s):
    """Label process events of ground-truth processes; return (events, per-process label rows)."""
    df = df.copy()
    creates = df[df["event_id"] == 1]
    label_rows = []
    for g in gt.itertuples():
        hit = creates[(creates["host"] == g.host) & (creates["pid"] == g.pid)
                      & ((creates["t"] - g.start).abs() <= tolerance_s)]
        status = "observable" if len(hit) else ("not_collected" if g.host not in set(df["host"]) else "unobservable")
        if len(hit):
            guid = hit["process_guid"].iloc[0]
            m = df["process_guid"] == guid
            df.loc[m, "label"] = "attack"
            df.loc[m, "attack_name"] = g.scenario
        label_rows.append({"scenario": g.scenario, "host": g.host, "pid": g.pid, "start": g.start,
                           "status": status})
    return df, pd.DataFrame(label_rows)


# LOAD ------

def load_events():
    """Return labeled process events with part, stream and t columns, like the ATLASv2 load_events."""
    c = cfg()
    df = pd.read_parquet(cache_root() / "processes.parquet")
    df, _ = apply_labels(df, ground_truth(), c["label_tolerance_s"])
    date = df["timestamp"].dt.strftime("%Y-%m-%d")
    train = date.isin(c["lodo_days"])
    df["part"] = np.where(train, "train", np.where(df["label"] == "attack", "attack", "test_background"))
    # one stream per host for train days and one for test days, attacks inside the test stream
    df["stream"] = df["host"] + np.where(train, "-train", "-test")
    df["split"] = np.where(train, "train", "test")
    return df


def load_labels():
    """Return the per-process ground-truth status (observable, unobservable, not_collected)."""
    df = pd.read_parquet(cache_root() / "processes.parquet")
    return apply_labels(df, ground_truth(), cfg()["label_tolerance_s"])[1]


def load_flows():
    """Return the aggregated flows."""
    return pd.read_parquet(cache_root() / "flows.parquet")


# MAIN ------

def add_hosts(workers=6):
    """Bring the cache to the configured hosts without re-reading hosts it already holds.

    Every cache file is a concatenation of per host-day parses (record numbers and parent command lines are per
    host), so parsing only the downloaded files of hosts missing from the cache and appending them gives the same
    cache as a full rebuild. Rows of hosts no longer configured are dropped. The previous files are kept under
    cache/before_add_hosts/.
    """
    out = cache_root()
    keep = {host_name(h) for h in cfg()["hosts"]}
    procs = pd.read_parquet(out / "processes.parquet")
    flows = pd.read_parquet(out / "flows.parquet")
    lateral = pd.read_parquet(out / "lateral.parquet")
    types = json.loads((out / "event_types.json").read_text(encoding="utf-8"))
    backup = out / "before_add_hosts"
    backup.mkdir(exist_ok=True)
    for name in ("processes.parquet", "flows.parquet", "lateral.parquet", "event_types.json"):
        (backup / name).write_bytes((out / name).read_bytes())
    have = set(procs["host"])
    files = [(p, h, d) for p, h, d in raw_files() if h in keep and h not in have]
    missing = keep - have - {h for _, h, _ in files}
    if missing:
        raise RuntimeError(f"no downloaded files for configured hosts {sorted(missing)}")
    window = cfg()["feature_window_s"]
    new_procs, new_flows = [], []
    with Pool(workers) as pool:
        for (path, host, day), (pr, fl, ty) in zip(files, pool.imap(parse_host_day,
                                                                   [(str(p), h, d, window) for p, h, d in files])):
            new_procs += pr
            new_flows += fl
            types[f"{host}/{day}"] = ty
            print(f"{host} {day}: {sum(ty.values())} events, {sum(1 for r in pr if r['event_id'] == 1)} "
                  "process creations", flush=True)
    from score.device import config as device_config
    ccfg = device_config.load()["cross_host"]
    prefixes = tuple(cfg()["internal_prefixes"])
    with Pool(workers) as pool:
        new_lateral = [r for rows in pool.imap(parse_lateral, [(str(p), h, ccfg, prefixes) for p, h, _ in files])
                       for r in rows]
    procs = pd.concat([procs[procs["host"].isin(keep)], finish_processes(pd.DataFrame(new_procs))],
                      ignore_index=True).sort_values(["host", "t", "event_id"], kind="stable").reset_index(drop=True)
    flows = pd.concat([flows[flows["host"].isin(keep)], pd.DataFrame(new_flows)], ignore_index=True)
    lateral = pd.concat([lateral[lateral["host"].isin(keep)], pd.DataFrame(new_lateral)],
                        ignore_index=True).sort_values("t", kind="stable").reset_index(drop=True)
    types = {k: v for k, v in types.items() if k.split("/")[0] in keep}
    procs.to_parquet(out / "processes.parquet", index=False)
    flows.to_parquet(out / "flows.parquet", index=False)
    lateral.to_parquet(out / "lateral.parquet", index=False)
    (out / "event_types.json").write_text(json.dumps(types, indent=1), encoding="utf-8")
    print(f"cache: {procs['host'].nunique()} hosts, {int((procs['event_id'] == 1).sum())} process creations, "
          f"{len(lateral)} lateral-port flows")


def main():
    """Build the OpTC Parquet cache from the downloaded host-day files."""
    parser = argparse.ArgumentParser(description="Build the OpTC Parquet cache under DATA_DIR")
    parser.add_argument("--force", action="store_true", help="rebuild even if cached")
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--lateral", action="store_true", help="only extract the individual lateral-port flows")
    parser.add_argument("--add-hosts", action="store_true", help="parse only configured hosts missing from the cache")
    a = parser.parse_args()
    if a.add_hosts:
        add_hosts(a.workers)
    elif a.lateral:
        build_lateral(a.workers)
    else:
        build_cache(a.workers, a.force)


if __name__ == "__main__":
    main()
