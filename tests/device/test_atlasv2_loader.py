"""Checks the ATLASv2 loader's dedup, day split and label matching without the dataset."""

import io

import pandas as pd

from device_research.loaders import atlasv2
from device_research.settings import load_config


# HELPERS ------

def frame(rows):
    """Build an event frame from (capture_id, record_id, timestamp) tuples."""
    return atlasv2.to_frame([
        {"timestamp": t, "host": "h1", "capture_id": c, "stream_type": "attack", "record_id": r,
         "event_id": 1, "pid": "100", "parent_pid": None}
        for c, r, t in rows
    ])


def xml_event(event_id, record_id, system_time, pid, image, guid):
    """Return one Sysmon event in the ATLASv2 XML export shape."""
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<EventID>{event_id}</EventID><TimeCreated SystemTime='{system_time}'/>"
        f"<EventRecordID>{record_id}</EventRecordID></System><EventData>"
        f"<Data Name='ProcessGuid'>{guid}</Data><Data Name='ProcessId'>{pid}</Data>"
        f"<Data Name='Image'>{image}</Data></EventData></Event>"
    )


# DEDUP ------

def test_dedup_drops_repeats_within_a_capture():
    """A cumulative export repeats records; one copy is kept."""
    df = frame([("h2-benign", 7, "2022-07-18T01:00:00Z"), ("h2-benign", 7, "2022-07-18T01:00:00Z"),
                ("h2-benign", 8, "2022-07-18T01:00:01Z")])
    assert list(atlasv2.dedup(df)["record_id"]) == [7, 8]


def test_dedup_keeps_same_record_id_in_different_captures():
    """Snapshot restores reuse record ids, so captures never dedup against each other."""
    df = frame([("h1-m1", 5442, "2022-07-19T16:51:08Z"), ("h1-m2", 5442, "2022-07-19T19:42:08Z")])
    assert len(atlasv2.dedup(df)) == 2


def test_dedup_sorts_newest_first_exports_by_time():
    """ATLASv2 XML lists newest first; the stream comes out oldest first."""
    df = frame([("h1-s1", 2, "2022-07-19T13:00:02Z"), ("h1-s1", 1, "2022-07-19T13:00:01Z")])
    assert list(atlasv2.dedup(df)["record_id"]) == [1, 2]


# SPLIT ------

def test_split_boundaries_follow_config():
    """Inclusive UTC dates: Jul 16 end is train, Jul 17 is calibrate, Jul 18 starts test."""
    split = load_config()["atlasv2"]["split"]
    ts = pd.Series(pd.to_datetime([
        "2022-07-14T23:59:59.999Z", "2022-07-15T00:00:00Z", "2022-07-16T23:59:59.999Z",
        "2022-07-17T00:00:00Z", "2022-07-17T23:59:59.999Z", "2022-07-18T00:00:00Z",
        "2022-07-19T23:59:59.999Z", "2022-07-20T00:00:00Z",
    ], utc=True, format="ISO8601"))
    assert list(atlasv2.assign_split(ts, split)) == [
        "unused", "train", "train", "calibrate", "calibrate", "test", "test", "unused",
    ]


# LABELS ------

def test_cb_guid_decodes_pid_and_start():
    """PID and start time come from the GUID, not the process_id column."""
    pid, start = atlasv2.decode_cb_guid("7DMF69PK-05e59b07-000001fc-00000000-1d89b702c772df6")
    assert pid == 508
    assert start.strftime("%Y-%m-%d %H:%M") == "2022-07-19 13:05"


def test_labels_mark_observable_and_unobservable():
    """A labeled process with an EID 1 is attack; one started before the capture is unobservable."""
    xml = "<Events>" + "".join([
        xml_event(1, 1, "2022-07-19T13:20:00.0000000Z", 1504, "C:\\Users\\a\\payload.exe", "{G1}"),
        xml_event(5, 2, "2022-07-19T13:30:00.0000000Z", 508, "C:\\Windows\\System32\\lsass.exe", "{G0}"),
        xml_event(1, 3, "2022-07-19T13:31:00.0000000Z", 900, "C:\\Windows\\System32\\cmd.exe", "{G2}"),
    ]) + "</Events>"
    df = atlasv2.dedup(atlasv2.to_frame(atlasv2.sysmon_rows(io.BytesIO(xml.encode()), "h1", "h1-s1", "attack")))
    labels = [
        {"pid": 1504, "image": "c:\\users\\a\\payload.exe", "start": pd.Timestamp("2022-07-19T13:20:01Z")},
        {"pid": 508, "image": "c:\\windows\\system32\\lsass.exe", "start": pd.Timestamp("2022-07-19T13:05:09Z")},
    ]
    out, rows = atlasv2.apply_labels(df, labels, "h1-s1", tolerance_s=5)
    assert list(out["label"]) == ["attack", "unobservable", "benign"]
    assert [r["status"] for r in rows] == ["observable", "unobservable"]
