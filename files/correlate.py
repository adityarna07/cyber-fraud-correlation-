"""
FinSpark'26 - Problem Statement 2 Prototype
AI-Driven Correlation of Cybersecurity Telemetry & Transactional Behaviour

This is a rule-based correlation engine (v1 prototype).
It ingests security events + transaction logs, correlates them on
user_id + time proximity, and flags "harvest-now-decrypt-later" style
risk when a security anomaly precedes a transactional anomaly for the
same user within a short window.

A future version replaces the rule engine with an ML/LLM scoring layer
(see README) but the correlation logic and schema stay the same.
"""

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

DATA_DIR = Path(__file__).parent / "data"
DATA_DIR.mkdir(exist_ok=True)

USERS = [f"U{i:03d}" for i in range(1, 21)]
LOCATIONS = ["Pune", "Mumbai", "Delhi", "Bangalore", "Unknown-VPN", "Foreign-IP"]

SECURITY_EVENT_TYPES = [
    "failed_login",
    "ip_mismatch",
    "malware_alert",
    "unusual_device",
    "encrypted_payload_anomaly",  # proxy for "harvest-now-decrypt-later" signal
]


def random_time(base, spread_minutes=120):
    return base + timedelta(minutes=random.randint(-spread_minutes, spread_minutes))


def generate_security_events(n=40):
    base = datetime(2026, 7, 16, 9, 0)
    rows = []
    for _ in range(n):
        rows.append({
            "user_id": random.choice(USERS),
            "timestamp": random_time(base).isoformat(),
            "event_type": random.choice(SECURITY_EVENT_TYPES),
            "location": random.choice(LOCATIONS),
            "severity": random.choice(["low", "medium", "high"]),
        })
    rows.sort(key=lambda r: r["timestamp"])
    return rows


def generate_transactions(n=60):
    base = datetime(2026, 7, 16, 9, 0)
    rows = []
    for _ in range(n):
        rows.append({
            "user_id": random.choice(USERS),
            "timestamp": random_time(base).isoformat(),
            "amount": round(random.uniform(200, 250000), 2),
            "location": random.choice(LOCATIONS),
            "channel": random.choice(["UPI", "NetBanking", "Card", "IMPS"]),
        })
    rows.sort(key=lambda r: r["timestamp"])
    return rows


def save_csv(rows, filename, fieldnames):
    path = DATA_DIR / filename
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


# ---------------------------------------------------------------------------
# Correlation engine (rule-based v1)
# ---------------------------------------------------------------------------

def parse_ts(row):
    return datetime.fromisoformat(row["timestamp"])


def correlate(security_events, transactions, window_minutes=30):
    """
    For each transaction, look for a security event on the same user
    within `window_minutes` before it. If found, compute a rule-based
    risk/confidence score based on severity, event type, and location
    mismatch.
    """
    flags = []

    for txn in transactions:
        txn_time = parse_ts(txn)
        candidate_events = [
            e for e in security_events
            if e["user_id"] == txn["user_id"]
            and 0 <= (txn_time - parse_ts(e)).total_seconds() / 60 <= window_minutes
        ]

        if not candidate_events:
            continue

        # pick the most severe candidate event
        severity_score = {"low": 0.2, "medium": 0.5, "high": 0.8}
        best_event = max(candidate_events, key=lambda e: severity_score[e["severity"]])

        score = severity_score[best_event["severity"]]

        # bump score for high-signal event types
        if best_event["event_type"] == "encrypted_payload_anomaly":
            score += 0.15
            quantum_flag = True
        else:
            quantum_flag = False

        # bump score if location mismatch between security event and txn
        if best_event["location"] != txn["location"]:
            score += 0.1

        # bump score for large transaction amount (potential fraud extraction)
        if txn["amount"] > 100000:
            score += 0.1

        score = min(round(score, 2), 0.99)

        if score >= 0.5:
            flags.append({
                "user_id": txn["user_id"],
                "txn_time": txn["timestamp"],
                "txn_amount": txn["amount"],
                "txn_channel": txn["channel"],
                "txn_location": txn["location"],
                "security_event": best_event["event_type"],
                "security_severity": best_event["severity"],
                "security_location": best_event["location"],
                "minutes_before_txn": round((txn_time - parse_ts(best_event)).total_seconds() / 60, 1),
                "confidence": score,
                "quantum_risk_flag": quantum_flag,
            })

    flags.sort(key=lambda f: f["confidence"], reverse=True)
    return flags


# ---------------------------------------------------------------------------
# Presentation layer
# ---------------------------------------------------------------------------

def print_report(flags):
    print("=" * 72)
    print(" FinSpark'26 — AI-Driven Threat/Fraud Correlation Engine")
    print(" Problem Statement 2: Cybersecurity Telemetry x Transaction Behaviour")
    print("=" * 72)
    print(f"\n{len(flags)} correlated risk event(s) detected.\n")

    for i, f in enumerate(flags, 1):
        risk_label = "CRITICAL" if f["confidence"] >= 0.8 else "HIGH" if f["confidence"] >= 0.65 else "MEDIUM"
        print(f"[{i}] User {f['user_id']}  |  Risk: {risk_label}  |  AI Confidence: {f['confidence']*100:.0f}%")
        print(f"    Security signal : {f['security_event']} (severity={f['security_severity']}, loc={f['security_location']})")
        print(f"    Transaction     : ₹{f['txn_amount']:,.2f} via {f['txn_channel']} at {f['txn_location']}")
        print(f"    Time gap        : security event {f['minutes_before_txn']} min before transaction")
        if f["quantum_risk_flag"]:
            print("    ⚠  Quantum risk indicator: possible harvest-now-decrypt-later pattern")
        print("    Explanation     : Flagged due to security anomaly closely preceding an "
              "unusual transaction for the same user, "
              + ("with a cross-location mismatch. " if f["security_location"] != f["txn_location"] else "")
              + ("Large transaction amount increases risk weighting." if f["txn_amount"] > 100000 else ""))
        print("-" * 72)


def main():
    security_events = generate_security_events()
    transactions = generate_transactions()

    save_csv(security_events, "security_events.csv",
              ["user_id", "timestamp", "event_type", "location", "severity"])
    save_csv(transactions, "transactions.csv",
              ["user_id", "timestamp", "amount", "location", "channel"])

    flags = correlate(security_events, transactions)
    print_report(flags)

    print(f"\nSynthetic data written to: {DATA_DIR}/security_events.csv, {DATA_DIR}/transactions.csv")


if __name__ == "__main__":
    main()
