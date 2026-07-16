# AI-Driven Correlation of Cybersecurity Telemetry & Transactional Behaviour

**FinSpark'26 — Problem Statement 2**

## Problem
Banks generate huge volumes of cybersecurity telemetry and transactional data,
but these are analyzed in silos. This means threats like account takeover,
fraud, and emerging quantum risks (harvest-now-decrypt-later attacks) often
go undetected until it's too late.

## Our Approach
We built a **correlation engine** that ingests:
- Security telemetry (failed logins, IP mismatches, malware alerts, unusual
  devices, encrypted payload anomalies)
- Transactional data (amount, channel, location, timestamp)

...and flags transactions that occur shortly after a security anomaly for
the same user, producing a **risk confidence score** and a human-readable
explanation for each flag (explainable AI, not a black box).

This v1 prototype uses a transparent **rule-based scoring model** as the
correlation core — a deliberate choice for explainability and speed. The
same schema and pipeline are designed to plug into an ML/LLM-based scoring
layer (e.g. a fine-tuned classifier or an LLM-as-judge reasoning step) as a
v2 upgrade without changing the data contracts.

## How it Detects Quantum-Related Risk
`encrypted_payload_anomaly` events act as a proxy signal for
harvest-now-decrypt-later activity — attackers exfiltrating encrypted data
today to decrypt once quantum computing matures. When this event type
precedes a transaction, the engine raises a dedicated **quantum risk flag**
in addition to the standard confidence score.

## Run it
```bash
python3 correlate.py
```
This generates synthetic security + transaction data (`data/*.csv`) and
prints a correlation report with confidence scores, explanations, and
quantum risk flags.

## Roadmap (post-hackathon)
- Replace rule-based scoring with a trained anomaly-detection model
- Real-time streaming ingestion (Kafka / cloud pub-sub)
- Feedback loop: analyst confirms/rejects flags to retrain the model
- Dashboard UI for SOC + fraud teams
