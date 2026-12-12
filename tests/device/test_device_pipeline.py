"""Device pipeline on a tiny hand-made bundle: points, lineage across a chain, alerts and plain reasons."""

import json
from datetime import datetime, timedelta, timezone

import numpy as np

from score.device.pipeline import DevicePipeline, load_bundle

T0 = datetime(2022, 7, 19, 14, 0, tzinfo=timezone.utc)


class FlatAutoencoder:
    """Reconstruction error 0 for every process (so the autoencoder adds no points)."""

    def errors(self, x):
        return np.zeros(len(x))


def write_bundle(path):
    """Write a bundle whose only Sigma rule matches payload.exe; return the folder."""
    bundle = {"variant": "path", "roots": ["explorer.exe"], "thresholds": {"1": 120.0, "2": 120.0, "5": 60.0},
              "caps": {"sigma": 50, "novelty": 30, "autoencoder": 30}, "p_floor": 0.0001, "p_zero": 0.01,
              "fusion_cap": 100, "feature_size": 16,
              "sigma_rules": [{"id": "r1", "title": "Payload started", "level": "high",
                               "sql": "SELECT * FROM logs WHERE image LIKE '%payload.exe'"}],
              "sigma_weights": {"r1": 4.0}}
    (path / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")
    # benign calibration: Sigma and novelty never fired, autoencoder errors spread out
    np.savez(path / "calibrators.npz", sigma=np.zeros(1000), novelty=np.zeros(1000),
             autoencoder=np.linspace(0, 1, 1000))
    (path / "novelty.json").write_text(json.dumps(
        {"h1": {"exes": ["c:\\windows\\explorer.exe"], "pairs": [], "templates": []}}), encoding="utf-8")
    return path


def proc(n, image, parent_image, guid, parent_guid, seconds, cmd="x", host="h1"):
    """Return one PROCESS_START event dict."""
    return {"event_id": f"e{n}", "event_type": "PROCESS_START", "source_record_id": str(n),
            "timestamp": T0 + timedelta(seconds=seconds), "hostname": host, "user": "u", "image": image,
            "parent_image": parent_image, "command_line": cmd, "process_guid": guid, "parent_process_guid": parent_guid,
            "pid": n, "parent_pid": None, "metadata": {}}


def pipeline(tmp_path, budget=5, warmup_s=0):
    """Return a pipeline on the tiny bundle."""
    bundle, cal, memory = load_bundle(write_bundle(tmp_path))
    return DevicePipeline(bundle, cal, memory, FlatAutoencoder(), budget,
                          {"exit_grace_s": 3600, "stale_after_days": 7}, warmup_s=warmup_s)


def test_chain_accumulates_and_alerts_with_reasons(tmp_path):
    """explorer -> cmd -> payload: novelty and Sigma add up along the chain and the payload alerts."""
    p = pipeline(tmp_path)
    rows = p.score([proc(1, "C:\\Windows\\explorer.exe", "C:\\Windows\\userinit.exe", "{E}", None, 0),
                    proc(2, "C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\explorer.exe", "{C}", "{E}", 60),
                    proc(3, "C:\\Users\\a\\payload.exe", "C:\\Windows\\System32\\cmd.exe", "{P}", "{C}", 7200)])
    explorer, cmd, payload = rows
    assert cmd["lineage_score"] < payload["lineage_score"] and explorer["evidence"]["novelty"] > 0
    # p = 1 / 1001 against 1000 calibration processes: 50 x log10(1001) / 4 points
    assert abs(payload["evidence"]["sigma"] - 50 * np.log10(1001) / 4) < 0.01
    assert payload["rule_hits"][0]["title"] == "Payload started"
    assert payload["alert"] and not cmd["alert"]
    text = " ".join(payload["reasons"])
    assert "Payload started" in text and "payload.exe" in text and "cmd.exe" in text and "Alert" in text
    # explorer is a root: its child starts a new lineage
    assert cmd["lineage_score"] == cmd["own_points"]


def test_novelty_is_learned_per_host_and_the_budget_sets_the_threshold(tmp_path):
    """A program seen once is not new the second time; budget 1 uses the stricter threshold."""
    p = pipeline(tmp_path, budget=1)
    a = p.score([proc(1, "C:\\a.exe", "C:\\b.exe", "{A}", None, 0)])[0]
    b = p.score([proc(2, "C:\\a.exe", "C:\\b.exe", "{A2}", None, 10)])[0]
    assert a["evidence"]["novelty"] > 0 and b["evidence"]["novelty"] == 0
    assert a["alert_threshold"] == 120.0
    assert b["reasons"] == ["Nothing suspicious about this process."]


def test_process_end_starts_the_exit_grace(tmp_path):
    """A child logged after its parent's exit inherits within the grace, not after it."""
    p = pipeline(tmp_path)
    parent = proc(1, "C:\\Users\\a\\payload.exe", "C:\\x.exe", "{P}", None, 0)
    end = {"event_id": "end", "event_type": "PROCESS_END", "source_record_id": "2", "timestamp": T0 + timedelta(seconds=5),
           "hostname": "h1", "process_guid": "{P}", "pid": 1}
    soon = p.score([parent, end, proc(3, "C:\\y.exe", "C:\\Users\\a\\payload.exe", "{Y}", "{P}", 1000)])
    late = p.score([proc(4, "C:\\z.exe", "C:\\Users\\a\\payload.exe", "{Z}", "{P}", 9000)])
    assert soon[1]["lineage_score"] > soon[1]["own_points"]
    assert late[0]["lineage_score"] == late[0]["own_points"]


# WARM-UP, RESTORE AND CHAINS ------

def attack(n0, seconds, host, g):
    """Return explorer -> cmd -> payload on a host, the payload one hour after cmd."""
    return [proc(n0, "C:\\Windows\\explorer.exe", "C:\\Windows\\userinit.exe", "{" + g + "E}", None, seconds,
                 host=host),
            proc(n0 + 1, "C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\explorer.exe", "{" + g + "C}", "{" + g + "E}",
                 seconds + 60, host=host),
            proc(n0 + 2, "C:\\Users\\a\\payload.exe", "C:\\Windows\\System32\\cmd.exe", "{" + g + "P}", "{" + g + "C}",
                 seconds + 3660, host=host)]


def test_a_new_computer_warms_up_before_it_can_alert(tmp_path):
    """On a host the bundle does not know, nothing alerts during warm-up and warm-up processes pass no points;
    after warm-up a new chain alerts as on a known host."""
    p = pipeline(tmp_path, warmup_s=7200)
    during = p.score(attack(1, 0, "lab-pc", "A"))
    assert not any(r["alert"] for r in during) and all(r["warmup"] for r in during)
    assert during[2]["own_points"] > 0 and during[2]["lineage_score"] == 0
    assert "Warm-up" in during[2]["reasons"][-1]
    # a child of a warm-up process inherits nothing
    child = p.score([proc(9, "C:\\Users\\a\\x.exe", "C:\\Users\\a\\payload.exe", "{K}", "{AP}", 7300,
                          host="lab-pc")])[0]
    assert not child["warmup"] and child["lineage_score"] == child["own_points"]
    after = p.score([proc(10, "C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\explorer.exe", "{BC}", "{AE}", 7400,
                          cmd="new", host="lab-pc"),
                     proc(11, "C:\\Users\\b\\payload.exe", "C:\\Windows\\System32\\cmd.exe", "{BP}", "{BC}", 7500,
                          cmd="new", host="lab-pc")])
    assert after[1]["alert"] and not after[1]["warmup"]
    status = p.hosts()[0]
    assert status["hostname"] == "lab-pc" and not status["known_to_model"] and not status["learning"]
    assert status["warmup_until"] == T0.timestamp() + 7200


def test_hosts_the_bundle_knows_never_warm_up(tmp_path):
    """h1 has novelty memory in the bundle (a replayed ATLASv2 host): it alerts at once."""
    p = pipeline(tmp_path, warmup_s=7200)
    rows = p.score(attack(1, 0, "h1", "A"))
    assert rows[2]["alert"] and not rows[2]["warmup"]
    assert p.hosts()[0]["known_to_model"] and p.hosts()[0]["warmup_until"] is None


def test_restore_relearns_programs_and_the_warmup_start(tmp_path):
    """After a restart the stored process events refill novelty memory, and warm-up still counts from the first."""
    history = [{"hostname": "lab-pc", "timestamp": T0, "image": "C:\\a.exe", "parent_image": "C:\\b.exe",
                "command_line": "x"}]
    p = pipeline(tmp_path, warmup_s=600)
    assert p.restore(history) == 1
    again = p.score([proc(1, "C:\\a.exe", "C:\\b.exe", "{A}", None, 900, host="lab-pc")])[0]
    assert again["evidence"]["novelty"] == 0 and not again["warmup"]


def test_processes_of_one_chain_share_a_chain_id(tmp_path):
    """cmd and payload under one explorer (a root) share cmd's chain. In the second copy cmd is no longer new, so
    it has no points and the chain starts at its payload."""
    p = pipeline(tmp_path)
    a = p.score(attack(1, 0, "h1", "A"))
    b = p.score(attack(4, 100, "h1", "B"))
    assert a[1]["chain_id"] == a[2]["chain_id"] == "ac"
    assert b[1]["own_points"] == 0 and b[2]["chain_id"] == "bp"
