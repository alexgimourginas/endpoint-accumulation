# Sanity checks for the endpoint composite score (rule cap and prior-only chain score)
#
# Usage:
#   from the repository root:
#   python -m score.device.v1.test_scoring_sanity

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from score.device.v1.endpoint_model import compute_chain_scores

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


# EVENT BUILDERS ----------------------------------------

def r3_event(event_id, offset_s, device="device-test"):
    """USB-launched executable, fires R3 (45)."""
    return {
        "event_id": event_id,
        "device_id": device,
        "event_type": "usb_event",
        "new_executable_started": True,
        "exe_path": "E:/payload.exe",
        "timestamp": (T0 + timedelta(seconds=offset_s)).isoformat(),
    }


def r6_event(event_id, offset_s, device="device-test"):
    """Security component disabled, fires R6 (50)."""
    return {
        "event_id": event_id,
        "device_id": device,
        "event_type": "security_change",
        "component": "defender",
        "new_status": "disabled",
        "timestamp": (T0 + timedelta(seconds=offset_s)).isoformat(),
    }


# CHECKS ----------------------------------------

def score_case(events):
    """Score events with the full model and return results keyed by event_id."""
    return {r["event_id"]: r for r in compute_chain_scores(events)}


def print_breakdown(label, r):
    """Print the per-layer breakdown for one scored event."""
    print(f"  {label:<28} S_rules={r['layer1_rule_score']:>3}  "
          f"AnomalyPoints={r['layer2_anomaly_score']:>5.2f}  "
          f"C_chain={r['layer3_chain_intensity']:>7.4f}  "
          f"ChainPoints={r['layer3_chain_points']:>5.2f}  "
          f"DeviceRisk={r['composite_score']:>6.2f}  {r['severity']}")


def check(name, r, chain_points, risk, severity):
    """Assert one event's chain points, composite score and tier."""
    ok = (r["layer3_chain_points"] == chain_points and r["composite_score"] == risk
          and r["severity"] == severity)
    status = "PASS" if ok else "FAIL"
    print(f"  -> {status}: expected ChainPoints {chain_points}, DeviceRisk {risk}, {severity}")
    return ok


def main():
    results = []

    print("a) isolated R6 event, no history")
    a = score_case([r6_event("a1", 0)])
    print_breakdown("R6", a["a1"])
    results.append(check("a", a["a1"], 0, 50, "MEDIUM"))

    print("\nb) R3 event, then R6 on the same device 30 s later")
    b = score_case([r3_event("b1", 0), r6_event("b2", 30)])
    print_breakdown("R3 (t=0)", b["b1"])
    print_breakdown("R6 (t=30)", b["b2"])
    results.append(check("b", b["b2"], 15, 65, "HIGH"))

    print("\nc) R3 event, then R6 on the same device 700 s later")
    c = score_case([r3_event("c1", 0), r6_event("c2", 700)])
    print_breakdown("R3 (t=0)", c["c1"])
    print_breakdown("R6 (t=700)", c["c2"])
    results.append(check("c", c["c2"], 0, 50, "MEDIUM"))

    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
