"""Space axis, first look: do the labeled OpTC attacks move between hosts, and can flows link them?

Uses the aggregated eCAR flows (FLOW START and OPEN, per process, direction, src_ip, dest_ip, dest_port).
1. Host addresses: each downloaded host's own 10.x address, from the source of its outbound flows.
2. Attack flows: flows of labeled attack processes, by remote side (another downloaded host, another internal
   address, external) and destination port.
3. Cross-host lineage: an outbound flow from a labeled process on host A to host B is matched to an inbound flow
   on B from A's address to the same port that overlaps it in time (within a slack). The receiving process on B,
   and the processes it creates afterwards (descendants within the window), are checked against B's labels.
Analysis only: no accumulator uses these links.
"""

import json

import numpy as np
import pandas as pd

from device_research.loaders import optc_ecar
from device_research.settings import REPO_ROOT


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "optc_crosshost.json"
MD_FILE = RESULTS_DIR / "optc_crosshost.md"
# Inbound and outbound timestamps of one connection come from two hosts' clocks
SLACK_S = 5
# Children of the receiving process created within this long after the connection count as its descendants
DESCENDANT_WINDOW_S = 3600
# OpTC hosts sit on 142.20.0.0/16 (the enterprise network, with the domain controller) and on a 10.x network
INTERNAL_PREFIXES = ("142.20.", "10.")
# A host's own addresses: sources of its outbound flows with at least this many connections
MIN_OWN_CONNECTIONS = 100
# Inbound connections from other downloaded hosts this long before a host's first labeled process
LEAD_S = 600
# Broadcast and multicast name and service discovery between all hosts, left out of the lead-in view
DISCOVERY_PORTS = {"137", "138", "1900", "5355"}
# Labeled processes created on the target this close to a matched connection
NEAR_S = 60


# HELPERS ------

def host_addresses(flows):
    """Return {host: its own internal addresses}: frequent sources of its outbound flows."""
    out = flows[(flows["direction"] == "outbound") & flows["src_ip"].str.startswith(INTERNAL_PREFIXES, na=False)]
    counts = out.groupby(["host", "src_ip"])["count"].sum()
    return {h: sorted(g.index.get_level_values(1)[g >= MIN_OWN_CONNECTIONS])
            for h, g in counts.groupby(level=0)}


def remote(row):
    """Return the far-end address of a flow from its own host's point of view."""
    return row["dest_ip"] if row["direction"] == "outbound" else row["src_ip"]


def kind(ip, addr_to_host):
    """Classify a remote address."""
    if ip in addr_to_host:
        return f"downloaded host {addr_to_host[ip]}"
    if isinstance(ip, str) and ip.startswith(INTERNAL_PREFIXES):
        return "other internal"
    if isinstance(ip, str) and (ip.startswith("127.") or ip in ("::1", "0.0.0.0")):
        return "loopback"
    return "external"


def descendants(procs, root_guid, start, window):
    """Return process GUIDs created by root_guid (directly or transitively) within window seconds after start."""
    creates = procs[(procs["event_id"] == 1) & (procs["t"] >= start - SLACK_S) & (procs["t"] <= start + window)]
    children = creates.groupby("parent_process_guid")["process_guid"].apply(list).to_dict()
    out, frontier = set(), [root_guid]
    while frontier:
        g = frontier.pop()
        for c in children.get(g, []):
            if c not in out:
                out.add(c)
                frontier.append(c)
    return out


# ANALYSIS ------

def main():
    """Write host addresses, attack flow destinations and flow-matched cross-host links."""
    flows = optc_ecar.load_flows()
    procs = optc_ecar.load_events()
    flows["dest_port"] = flows["dest_port"].astype(str)
    addr = host_addresses(flows)
    addr_to_host = {a: h for h, addrs in addr.items() for a in addrs}
    attack = procs[procs["label"] == "attack"]
    attack_guids = {h: set(g["process_guid"]) for h, g in attack.groupby("host")}
    scenario_of = dict(zip(attack["process_guid"], attack["attack_name"]))

    af = flows[[a in attack_guids.get(h, set()) for a, h in zip(flows["actor_id"], flows["host"])]].copy()
    af["remote"] = af.apply(remote, axis=1)
    af["remote_kind"] = af["remote"].map(lambda ip: kind(ip, addr_to_host))
    af["scenario"] = af["actor_id"].map(scenario_of)
    summary = (af.groupby(["scenario", "host", "direction", "remote_kind"])["count"].sum()
               .reset_index().to_dict("records"))
    ports = (af[af["remote_kind"] != "loopback"].groupby(["scenario", "host", "remote_kind", "dest_port"])["count"]
             .sum().reset_index().sort_values("count", ascending=False).head(40).to_dict("records"))

    # flow-matched links from labeled processes to processes on other downloaded hosts
    links = []
    out_to_hosts = af[(af["direction"] == "outbound") & af["dest_ip"].isin(addr_to_host)]
    for r in out_to_hosts.itertuples():
        b = addr_to_host[r.dest_ip]
        inbound = flows[(flows["host"] == b) & (flows["direction"] == "inbound") & (flows["src_ip"] == r.src_ip)
                        & (flows["dest_port"] == r.dest_port) & (flows["first_t"] <= r.last_t + SLACK_S)
                        & (flows["last_t"] >= r.first_t - SLACK_S)]
        receivers = set(inbound["actor_id"])
        hit_labels = set()
        for q in receivers:
            if q in attack_guids.get(b, set()):
                hit_labels.add(q)
            below = descendants(procs[procs["host"] == b], q, r.first_t, DESCENDANT_WINDOW_S)
            hit_labels |= below & attack_guids.get(b, set())
        near = attack[(attack["host"] == b) & (attack["event_id"] == 1)
                      & ((attack["t"] - r.first_t).abs() <= NEAR_S)]
        target_new = procs[(procs["host"] == b) & (procs["event_id"] == 1) & (procs["t"] >= r.first_t - SLACK_S)
                           & (procs["t"] <= r.first_t + NEAR_S)]
        links.append({"scenario": r.scenario, "from_host": r.host, "from_image": r.image, "to_host": b,
                      "labeled_near": int(len(near)),
                      "new_on_target": sorted({str(i).rsplit("\\", 1)[-1] for i in target_new["image"]})[:6],
                      "dest_port": r.dest_port, "connections": int(r.count),
                      "first": str(pd.Timestamp(r.first_t, unit="s")), "receiving_processes": len(receivers),
                      "receiver_images": sorted({str(i) for i in inbound["image"]})[:5],
                      "labeled_on_target": len(hit_labels)})
    # reverse view: connections into each attacked host from other downloaded hosts just before its first
    # labeled process, whether or not the sending process is labeled
    lead = []
    first = attack[attack["event_id"] == 1].groupby("host")["t"].min()
    for b, t0 in first.items():
        inb = flows[(flows["host"] == b) & (flows["direction"] == "inbound") & flows["src_ip"].isin(addr_to_host)
                    & (flows["first_t"] <= t0) & (flows["first_t"] >= t0 - LEAD_S)
                    & ~flows["dest_port"].isin(DISCOVERY_PORTS)]
        inb = inb[inb["src_ip"].map(addr_to_host) != b]
        for r in inb.itertuples():
            a = addr_to_host[r.src_ip]
            sender = flows[(flows["host"] == a) & (flows["direction"] == "outbound") & (flows["dest_ip"] == r.dest_ip)
                           & (flows["dest_port"] == r.dest_port) & (flows["first_t"] <= r.last_t + SLACK_S)
                           & (flows["last_t"] >= r.first_t - SLACK_S)]
            lead.append({"to_host": b, "from_host": a, "dest_port": r.dest_port, "connections": int(r.count),
                         "receiver_image": r.image, "seconds_before_first_label": float(t0 - r.first_t),
                         "sender_images": sorted({str(i) for i in sender["image"]})[:4],
                         "sender_labeled": bool(sender["actor_id"].isin(attack_guids.get(a, set())).any())})
    report = {"host_addresses": addr, "attack_flow_summary": summary, "top_ports": ports, "links": links,
              "lead_in": lead, "labeled_hosts_downloaded": sorted(attack_guids)}
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


# REPORT ------

def short(path):
    """Return the file name of an eCAR image path."""
    return str(path).rsplit("\\", 1)[-1]


def write_markdown(r):
    """Write the address map, attack flow summary and links."""
    lines = ["# OpTC: do the labeled attacks move between hosts? (first look)", "",
             "Flows are eCAR FLOW START and OPEN events aggregated per process, direction, source and destination "
             "address, destination port and protocol. Analysis only.", "",
             "## Host addresses", "", "| Host | Address |", "|---|---|"]
    lines += [f"| {h} | {', '.join(a)} |" for h, a in r["host_addresses"].items()]
    lines += ["", "## Flows of labeled attack processes (connections)", "",
              "| Scenario | Host | Direction | Remote side | Connections |", "|---|---|---|---|---|"]
    lines += [f"| {x['scenario']} | {x['host']} | {x['direction']} | {x['remote_kind']} | {x['count']} |"
              for x in r["attack_flow_summary"]]
    lines += ["", "## Top destination ports of attack flows (loopback left out)", "",
              "| Scenario | Host | Remote side | Port | Connections |", "|---|---|---|---|---|"]
    lines += [f"| {x['scenario']} | {x['host']} | {x['remote_kind']} | {x['dest_port']} | {x['count']} |"
              for x in r["top_ports"]]
    lines += ["", "## Flow-matched links to other downloaded hosts", "",
              f"An outbound flow of a labeled process to another downloaded host, matched to inbound flows on that "
              f"host from the sender's address to the same port within {SLACK_S} s. Labeled descendants: labeled "
              f"processes on the target that are the receiving process or created by it within "
              f"{DESCENDANT_WINDOW_S // 60} min. WMI and service control run the payload through an already "
              "running wmiprvse.exe or services.exe, so the time-proximity columns are the informative ones.", "",
              "| Scenario | From | Sender image | To | Port | Connections | First | Receiver images | "
              f"Labeled descendants | Labeled within {NEAR_S} s | New processes on target within {NEAR_S} s |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
    for x in r["links"]:
        lines.append(f"| {x['scenario']} | {x['from_host']} | {short(x['from_image'])} | {x['to_host']} | "
                     f"{x['dest_port']} | {x['connections']} | {x['first'][:19]} | "
                     f"{', '.join(short(i) for i in x['receiver_images'])} | {x['labeled_on_target']} | "
                     f"{x['labeled_near']} | {', '.join(x['new_on_target']) or '-'} |")
    if not r["links"]:
        lines.append("| - | none found | | | | | | | | |")
    lines += ["", f"## Connections into each attacked host from other downloaded hosts, up to {LEAD_S // 60} min "
              "before its first labeled process", "",
              "| To | From | Port | Connections | Seconds before | Receiver image | Sender images | Sender labeled |",
              "|---|---|---|---|---|---|---|---|"]
    lines += [f"| {x['to_host']} | {x['from_host']} | {x['dest_port']} | {x['connections']} | "
              f"{x['seconds_before_first_label']:.0f} | {short(x['receiver_image'])} | "
              f"{', '.join(short(i) for i in x['sender_images'])} | {x['sender_labeled']} |" for x in r["lead_in"]]
    if not r["lead_in"]:
        lines.append("| none found | | | | | | | |")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
