"""Applies the pre-registered OpTC host rule (config/research.yaml, optc.host_selection) and sizes the download.

A host is used when it has a labeled malicious process in the corrected ground truth and the corrected release has
its file on every train day (lodo_days) and every test day. Writes device_research/results/optc_hosts.{json,md}.

    python -m device_research.experiments.optc_hosts
"""

import csv
import json
import re

from device_research.settings import REPO_ROOT, data_dir, load_config


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "optc_hosts.json"
MD_FILE = RESULTS_DIR / "optc_hosts.md"


def labeled_hosts(ocfg):
    """Return {host number: {scenario: labeled process rows}} from the corrected per-process ground truth."""
    hsel = ocfg["host_selection"]
    gt_dir = data_dir() / ocfg["dir"] / ocfg["labels_dir"]
    out = {}
    for sc in hsel["scenarios"]:
        path = gt_dir / hsel["label_files"].format(scenario=sc)
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = [x.strip() for x in line.split(",")]
            m = re.search(r"sysclient(\d+)", parts[0], re.I) if parts else None
            if len(parts) < 4 or not parts[1].isdigit() or not m:
                continue
            h = int(m.group(1))
            out.setdefault(h, {}).setdefault(f"sc{sc}", 0)
            out[h][f"sc{sc}"] += 1
    return out


def index_rows(ocfg):
    """Return {host number: {day: size in bytes}} from the release index."""
    out = {}
    with open(data_dir() / ocfg["dir"] / "index.csv", newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out.setdefault(int(r["host"]), {})[r["day"]] = int(r["size"])
    return out


# MAIN ------

def main():
    """Apply the rule, list every labeled host and write the results."""
    ocfg = load_config()["optc"]
    train, test = ocfg["lodo_days"], ocfg["host_selection"]["test_days"]
    labels, index = labeled_hosts(ocfg), index_rows(ocfg)
    earlier = set(ocfg["hosts"])
    rows = []
    for h in sorted(labels):
        days = index.get(h, {})
        missing_train = [d for d in train if d not in days]
        missing_test = [d for d in test if d not in days]
        used = not missing_train and not missing_test
        size = sum(days.get(d, 0) for d in train + test)
        rows.append({"host": h, "labels": labels[h], "missing_train_days": missing_train,
                     "missing_test_days": missing_test, "selected": used, "earlier_set": h in earlier,
                     "bytes_all_days": size})
    selected = [r for r in rows if r["selected"]]
    new = [r for r in selected if not r["earlier_set"]]
    report = {"rule": ocfg["host_selection"], "train_days": train, "hosts": rows,
              "selected": [r["host"] for r in selected], "download_hosts": [r["host"] for r in new],
              "download_bytes": sum(r["bytes_all_days"] for r in new),
              "selected_bytes": sum(r["bytes_all_days"] for r in selected)}
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    gb = 1e9
    lines = ["# OpTC host selection", "",
             "Pre-registered rule (config/research.yaml, optc.host_selection): a labeled malicious process in the "
             "corrected per-process ground truth, and the host's file on every train day (Sep 16-19) and every test "
             "day (Sep 20-25) of the corrected release (index.csv).", "",
             f"{len(rows)} labeled hosts, {len(selected)} selected. Download: {len(new)} hosts not in the earlier "
             f"set, {report['download_bytes'] / gb:.2f} GB (the earlier hosts that pass are already parsed in the "
             f"cache); all selected hosts together {report['selected_bytes'] / gb:.2f} GB.", "",
             "| Host | Labeled processes | Missing train days | Missing test days | Selected | Earlier set | GB |",
             "|---|---|---|---|---|---|---|"]
    for r in rows:
        lab = ", ".join(f"{k} {v}" for k, v in sorted(r["labels"].items()))
        lines.append(f"| {r['host']:04d} | {lab} | {', '.join(d[5:] for d in r['missing_train_days']) or '-'} | "
                     f"{', '.join(d[5:] for d in r['missing_test_days']) or '-'} | {'yes' if r['selected'] else 'no'} | "
                     f"{'yes' if r['earlier_set'] else ''} | {r['bytes_all_days'] / gb:.2f} |")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
