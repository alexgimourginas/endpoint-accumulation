"""Scores live Sysmon process events with the device model: Sigma, novelty, autoencoder, calibration, lineage.

The model is a bundle built from the ATLASv2 calibration days by device_research/build_device_bundle.py (rules and their
weights, novelty memory, autoencoder, calibrators, lineage variant and thresholds). Each PROCESS_START gets
calibrated points per source, fused, accumulated along its lineage (score.device.online.Lineage, with the
config state limits), and plain-language reasons. PROCESS_END events only end lineage state. State is per host.

Warm-up: a host the bundle has no novelty memory for (a new lab PC, not an ATLASv2 host) is scored but cannot alert
for warmup_s after its first process (event time). During warm-up the pipeline learns the host's programs, and its
processes pass no points down their lineage, so the warm-up's novelty does not linger in long-lived chains. Each
score row names its chain (the oldest ancestor with points), so alerts of one attack chain can share an incident.
"""

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from score.device import calibration, features, fusion, novelty, online, sigma_layer
from score.device.lineage import ZERO_GUID, norm_guid


# SETTINGS ------

SOURCES = ["sigma", "novelty", "autoencoder"]
NOVELTY_REASONS = ["first time {exe} has run on {host}", "first time {parent} has started {exe} on {host}",
                   "new command-line pattern for {exe} on {host}"]


# BUNDLE ------

def load_bundle(path):
    """Return the bundle dict, the calibrators and the novelty memory from a bundle folder."""
    path = Path(path)
    bundle = json.loads((path / "bundle.json").read_text(encoding="utf-8"))
    with np.load(path / "calibrators.npz") as z:
        calibrators = {s: calibration.Calibrator(z[s]) for s in SOURCES}
    raw = json.loads((path / "novelty.json").read_text(encoding="utf-8"))
    memory = {h: (set(m["exes"]), {tuple(p) for p in m["pairs"]}, set(m["templates"])) for h, m in raw.items()}
    return bundle, calibrators, memory


class KerasAutoencoder:
    """The bundle's autoencoder, loaded on first use (TensorFlow is slow to import)."""

    def __init__(self, path):
        """Remember where the model file is."""
        self.path, self.model = path, None

    def errors(self, x):
        """Return reconstruction errors for feature rows."""
        if self.model is None:
            import tensorflow  # noqa: F401  (load before keras, see score/device/autoencoder.py)
            from tensorflow import keras
            self.model = keras.models.load_model(self.path)
        from score.device import autoencoder
        return autoencoder.errors(self.model, x)


# PIPELINE ------

class DevicePipeline:
    """Holds the bundle and each host's novelty memory and lineage state."""

    def __init__(self, bundle, calibrators, memory, ae, budget, limits, warmup_s=0):
        """Use a loaded bundle; budget picks the alert threshold, limits bound lineage state, warmup_s is the
        learning time of hosts the bundle does not know."""
        self.b, self.cal, self.memory, self.ae, self.limits = bundle, calibrators, memory, ae, limits
        self.budget, self.warmup_s = budget, warmup_s
        # per host: first and latest process time (event time, seconds), and process key -> chain id
        self.first_seen, self.last_seen, self.chains = {}, {}, {}
        self.threshold = bundle["thresholds"][str(budget)]
        self.rules = [dict(r, skipped=None) for r in bundle["sigma_rules"]]
        self.titles = {r["id"]: (r["title"], r["level"]) for r in bundle["sigma_rules"]}
        self.host_memory, self.lineage = {}, {}
        # requests run in a thread pool; host state must be updated one batch at a time
        self.lock = threading.Lock()

    @classmethod
    def load(cls, path, budget, limits, warmup_s=0):
        """Load a bundle folder."""
        bundle, calibrators, memory = load_bundle(path)
        return cls(bundle, calibrators, memory, KerasAutoencoder(Path(path) / "autoencoder.keras"), budget, limits,
                   warmup_s)

    def host_state(self, host):
        """Return (novelty memory, lineage accumulator) for a host, starting from the bundle's train memory."""
        if host not in self.lineage:
            exes, pairs, templates = self.memory.get(host, (set(), set(), set()))
            self.host_memory[host] = (set(exes), set(pairs), set(templates))
            self.lineage[host] = online.Lineage(self.b["variant"], self.b["roots"], **self.limits)
            self.chains[host] = {}
        return self.host_memory[host], self.lineage[host]

    # WARM-UP AND CHAINS ------

    def seen(self, host, t):
        """Record a process time on a host (event time, seconds)."""
        self.first_seen.setdefault(host, t)
        self.last_seen[host] = max(t, self.last_seen.get(host, t))

    def warmup_until(self, host):
        """Return the end of a host's warm-up (seconds), or None for hosts the bundle knows or with warm-up off."""
        if host in self.memory or self.warmup_s <= 0 or host not in self.first_seen:
            return None
        return self.first_seen[host] + self.warmup_s

    def in_warmup(self, host, t):
        """Return whether a process at time t on the host falls in its warm-up."""
        end = self.warmup_until(host)
        return end is not None and t < end

    def restore(self, history):
        """Relearn novelty memory and first-seen times from stored PROCESS_START events (after a restart).

        history: dicts with hostname, timestamp, image, parent_image, command_line, in time order. Lineage state
        is not restored: processes that started before the restart begin new chains. Returns the events read.
        """
        n = 0
        with self.lock:
            for e in history:
                host = e.get("hostname") or ""
                mem, _ = self.host_state(host)
                self.novelty_keys(mem, e)
                self.seen(host, e["timestamp"].timestamp())
                n += 1
        return n

    def hosts(self):
        """Return each host's learning status: known to the model, first/latest process, warm-up end."""
        out = []
        with self.lock:
            for host in sorted(self.first_seen):
                end = self.warmup_until(host)
                out.append({"hostname": host, "known_to_model": host in self.memory,
                            "first_process_at": self.first_seen[host], "latest_process_at": self.last_seen[host],
                            "warmup_until": end, "learning": end is not None and self.last_seen[host] < end,
                            "programs_known": len(self.host_memory[host][0])})
        return out

    def chain_id(self, host, e, score, is_root):
        """Return the process's chain id (its oldest ancestor with points) and remember it while it has points."""
        chains = self.chains[host]
        g = norm_guid(e.get("process_guid"))
        if not g or g == ZERO_GUID:
            g = f"event:{e['event_id']}"
        parent = None if is_root else chains.get(norm_guid(e.get("parent_process_guid")))
        cid = parent or g
        if score > 0 and not is_root:
            chains[g] = cid
            live = self.lineage[host].state
            if len(chains) > 2 * len(live) + 10000:
                self.chains[host] = {k: v for k, v in chains.items() if k in live}
        return cid

    def frame(self, starts):
        """Return the Sigma/feature frame of the PROCESS_START events (fields Sigma reads, from metadata.sysmon)."""
        rows = []
        for e in starts:
            sysmon = (e.get("metadata") or {}).get("sysmon") or {}
            row = {col: sysmon.get(col) for col in sigma_layer.FIELD_MAP.values()}
            row.update(image=e.get("image"), command_line=e.get("command_line"), parent_image=e.get("parent_image"),
                       process_guid=e.get("process_guid"), pid=e.get("pid"), parent_pid=e.get("parent_pid"),
                       user=e.get("user") if e.get("user") is not None else sysmon.get("user"))
            rows.append(row)
        return pd.DataFrame(rows, index=pd.RangeIndex(len(rows)))

    def raw_sigma(self, frame):
        """Return (raw Sigma score, matched rule ids) per row."""
        hits = sigma_layer.match_rules(sigma_layer.build_db(frame), self.rules)
        matched = [[] for _ in range(len(frame))]
        for rule_id, keys in hits.items():
            for k in keys:
                matched[k].append(rule_id)
        raw = [sum(self.b["sigma_weights"].get(r, 0.0) for r in m) for m in matched]
        return np.array(raw, dtype=float), matched

    def points(self, source, raw):
        """Return calibrated points and p-values for raw scores of one source."""
        p = self.cal[source].p_values(raw)
        pts = calibration.points(p, self.b["caps"][source], self.b["p_floor"], self.b["p_zero"])
        return pts, p

    def score(self, events):
        """Score a batch of events in time order; return one score row per PROCESS_START."""
        with self.lock:
            return self.score_locked(events)

    def score_locked(self, events):
        """Score a batch while holding the lock."""
        events = sorted(events, key=lambda e: (e["timestamp"], int(e["source_record_id"])
                                               if str(e["source_record_id"]).isdigit() else 0))
        starts = [e for e in events if e["event_type"] == "PROCESS_START"]
        if starts:
            frame = self.frame(starts)
            sig_raw, matched = self.raw_sigma(frame)
            ae_raw = np.asarray(self.ae.errors(features.ae_matrix(frame, self.b["feature_size"])), dtype=float)
            sig_pts, _ = self.points("sigma", sig_raw)
            ae_pts, ae_p = self.points("autoencoder", ae_raw)
        out, i = [], 0
        for e in events:
            host = e.get("hostname") or ""
            mem, lin = self.host_state(host)
            t = e["timestamp"].timestamp()
            if e["event_type"] == "PROCESS_START":
                self.seen(host, t)
            if e["event_type"] == "PROCESS_END":
                lin.terminate(e["process_guid"], t, pid=e.get("pid"))
                continue
            if e["event_type"] != "PROCESS_START":
                continue
            new = self.novelty_keys(mem, e)
            nov_pts, _ = self.points("novelty", np.array([float(sum(new))]))
            pts = np.array([sig_pts[i], nov_pts[0], ae_pts[i]])
            own = float(fusion.fuse(pts[None, :], "additive", self.b["fusion_cap"])[0])
            warm = self.in_warmup(host, t)
            # in warm-up a process passes nothing down its lineage
            passed, passed_pts = (0.0, (0.0, 0.0, 0.0)) if warm else (own, tuple(pts))
            score = float(lin.create(t, passed, guid=e["process_guid"], parent_guid=e.get("parent_process_guid"),
                                     image=e["image"], points=passed_pts, pid=e.get("pid"),
                                     parent_pid=e.get("parent_pid")))
            alert = bool(score >= self.threshold) and not warm
            is_root = (features.basename(e["image"]) or "").lower() in lin.roots
            reasons = self.reasons(e, host, pts, matched[i], new, ae_p[i], passed, score, alert)
            if warm:
                end = datetime.fromtimestamp(self.warmup_until(host), timezone.utc)
                reasons = [r for r in reasons if r != "Nothing suspicious about this process."]
                reasons.append(f"Warm-up: the monitor is still learning this computer's normal programs (until "
                               f"{end:%Y-%m-%d %H:%M} UTC), so nothing alerts yet and this process passes no "
                               f"points to its children.")
            out.append({"event_id": e["event_id"], "event_ids": [e["event_id"]], "user": e.get("user"),
                        "hostname": host, "layer": "device", "own_points": round(own, 3),
                        "lineage_score": round(score, 3), "alert_threshold": round(self.threshold, 3),
                        "alert": alert,
                        "evidence": {s: round(float(v), 3) for s, v in zip(SOURCES, pts)},
                        "rule_hits": [{"id": r, "title": self.titles[r][0], "level": self.titles[r][1]}
                                      for r in matched[i]],
                        "chain_id": self.chain_id(host, e, score, is_root), "warmup": warm,
                        "reasons": reasons})
            i += 1
        return out

    def novelty_keys(self, mem, e):
        """Return which of the three novelty keys are new on this host, and learn them."""
        exes, pairs, templates = mem
        exe, pair, template = novelty.keys(e["image"], e.get("parent_image"), e.get("command_line"))
        new = [exe not in exes, pair not in pairs, template not in templates]
        exes.add(exe)
        pairs.add(pair)
        templates.add(template)
        return new

    def reasons(self, e, host, pts, matched, new, ae_p, own, score, alert):
        """Return plain-language reasons for one process's score."""
        exe = features.basename(e["image"]) or "this program"
        parent = features.basename(e.get("parent_image")) or "its parent"
        out = []
        if pts[0] > 0:
            names = ", ".join(f"'{self.titles[r][0]}' ({self.titles[r][1]})" for r in matched[:3])
            more = f" and {len(matched) - 3} more" if len(matched) > 3 else ""
            out.append(f"Matched Sigma rule {names}{more}: {pts[0]:.0f} points.")
        if pts[1] > 0:
            said = [r.format(exe=exe, parent=parent, host=host) for r, n in zip(NOVELTY_REASONS, new) if n]
            out.append(f"New on this computer ({'; '.join(said)}): {pts[1]:.0f} points.")
        if pts[2] > 0:
            out.append(f"Unusual command line compared with this network's normal activity (more unusual than "
                       f"{100 * (1 - ae_p):.2f}% of normal processes): {pts[2]:.0f} points.")
        if score > own + 1e-9:
            out.append(f"Started by {parent}, whose chain of parent programs already carried "
                       f"{score - own:.0f} points; together {score:.0f}.")
        if alert:
            out.append(f"Alert: {score:.0f} reached the alert level {self.threshold:.0f} (set to allow about "
                       f"{self.budget} false alerts per computer per week on normal activity).")
        return out or ["Nothing suspicious about this process."]
