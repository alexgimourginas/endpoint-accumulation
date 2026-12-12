"""Layer 1: SigmaHQ process_creation rules evaluated with pySigma's SQLite backend."""

import re
import sqlite3
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection


# SETTINGS ------

TABLE = "logs"

# Sigma (Sysmon) field name: event column in the common event shape
FIELD_MAP = {
    "Image": "image",
    "CommandLine": "command_line",
    "ParentImage": "parent_image",
    "ParentCommandLine": "parent_command_line",
    "User": "user",
    "IntegrityLevel": "integrity_level",
    "ProcessId": "pid",
    "ParentProcessId": "parent_pid",
    "ProcessGuid": "process_guid",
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


# RULES ------

def load_rules(rules_dir, statuses):
    """Convert every rule file to SQL; return one dict per rule with its query or the reason it was skipped."""
    backend = sqliteBackend()
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        entry = {"file": path.name, "id": None, "title": None, "level": None, "status": None,
                 "sql": None, "skipped": None}
        try:
            collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
            rule = collection.rules[0]
            entry.update(id=str(rule.id), title=rule.title,
                         level=rule.level.name.lower() if rule.level else None,
                         status=rule.status.name.lower() if rule.status else None)
            if entry["status"] not in statuses:
                entry["skipped"] = f"status {entry['status']}"
            else:
                queries = backend.convert(collection)
                entry["sql"] = queries[0] if len(queries) == 1 else None
                entry["skipped"] = None if entry["sql"] else f"{len(queries)} queries"
        except Exception as e:  # pySigma raises many error types for unsupported rules
            entry["skipped"] = f"conversion: {type(e).__name__}"
        rules.append(entry)
    return rules


# DATABASE ------

def regexp(pattern, value):
    """SQLite REGEXP: Sigma regexes are case-sensitive unless the rule says otherwise."""
    return value is not None and re.search(pattern, value) is not None


def build_db(events):
    """Load process creation events into an in-memory SQLite table named with Sigma fields."""
    conn = sqlite3.connect(":memory:")
    conn.create_function("REGEXP", 2, regexp, deterministic=True)
    cols = ", ".join(f"{name} TEXT COLLATE NOCASE" for name in FIELD_MAP)
    conn.execute(f"CREATE TABLE {TABLE} (row_key INTEGER PRIMARY KEY, {cols})")
    rows = []
    for key, r in zip(events.index, events[list(FIELD_MAP.values())].itertuples(index=False)):
        rows.append((int(key), *[None if v is None or v != v else str(v) for v in r]))
    marks = ", ".join("?" * (len(FIELD_MAP) + 1))
    conn.executemany(f"INSERT INTO {TABLE} VALUES ({marks})", rows)
    return conn


def match_rules(conn, rules):
    """Run each converted rule; return {rule id: [row keys]} and mark rules that fail at query time."""
    hits = {}
    for rule in rules:
        if rule["skipped"]:
            continue
        sql = rule["sql"].replace("SELECT *", "SELECT row_key", 1)
        try:
            keys = [k for (k,) in conn.execute(sql)]
        except sqlite3.Error as e:
            rule["skipped"] = f"query: {str(e).split(':')[0]}"
            continue
        if keys:
            hits[rule["id"]] = keys
    return hits


# SCORING ------

def layer1_points(row_keys, hits, rules, level_points, cap):
    """Return {row key: capped Layer 1 points} from rule hits and the level points table."""
    level = {r["id"]: r["level"] for r in rules}
    points = dict.fromkeys(row_keys, 0)
    for rule_id, keys in hits.items():
        for k in keys:
            points[k] += level_points.get(level[rule_id], 0)
    return {k: min(v, cap) for k, v in points.items()}


# CALIBRATED SCORING ------

def rule_weights(rules, train_fires, level_weights, train_host_weeks, noisy_rate):
    """Return {rule id: level weight / (1 + train fires per host-week / noisy_rate)}; train data only."""
    weights = {}
    for r in rules:
        if r["skipped"]:
            continue
        rate = train_fires.get(r["id"], 0) / train_host_weeks
        weights[r["id"]] = level_weights.get(r["level"], 0) / (1 + rate / noisy_rate)
    return weights


def raw_scores(row_keys, hits, weights):
    """Return {row key: summed weights of the rules that matched it}."""
    raw = dict.fromkeys(row_keys, 0.0)
    for rule_id, keys in hits.items():
        for k in keys:
            raw[k] += weights[rule_id]
    return raw
