# AI-TDPS: AI-Based Threat Detection & Prevention System

Capstone project (AI in Cyber Security). This folder contains a design report and a working prototype for a mid-sized enterprise.

**Main deliverable:** [report/Capstone_Report.pdf](report/Capstone_Report.pdf). The same report is also available as [Word](report/Capstone_Report.docx) and [Markdown](report/Capstone_Report.md). To rebuild the PDF, run `python report/build_report.py` and then `python report/build_pdf.py`.

## What the system does

1. **Ingests** raw firewall/NetFlow, DNS, identity (IdP/VPN) and EDR logs. It validates them and replaces user and host names with HMAC tokens (pseudonymisation).
2. **Engineers 27 behavioural features** per 15-minute host/user window, covering network, DNS, identity and endpoint behaviour.
3. **Detects** the top-5 threats (ransomware, phishing-led account takeover, C2 beaconing, data exfiltration, brute force) with a hybrid of:
   - a Random Forest classifier, for known attacks;
   - an Isolation Forest and a deep autoencoder trained on benign behaviour only, for zero-day anomalies.
4. **Fuses** these into a 0–100 risk score, maps it to a severity and to MITRE ATT&CK, and **explains** every alert with Shapley values and plain English.
5. **Responds** through SOAR-style playbooks with graded automation. Disruptive actions need analyst approval.
6. **Is stress-tested** against adversarial ML: an evasion attack, adversarial training, and label-flip poisoning with a sanitisation defence.

## Key results (held-out test set)

| Metric | Value |
|---|---|
| Random Forest macro-F1 | 0.969 |
| Fused system detection / false-positive rate | 98.6% / 3.2% |
| Unseen ransomware detected (RF alone → hybrid) | 0% → 100% |
| Evasion success (undefended → adv. trained + fusion) | 100% → 7.9% |

All numbers come from `outputs/metrics.json` and are regenerated on every run.

## Run it

```bash
pip install -r requirements.txt
python run_all.py --regen        # ~2-3 minutes: simulate data, train, evaluate, attack, explain
python report/build_report.py    # rebuild the report (.md + .docx) from the new metrics
```

Only `numpy`, `matplotlib` and `python-docx` are needed. All models are implemented in NumPy because scikit-learn, SciPy and pandas were blocked on the build machine. The classes follow the scikit-learn API, so they can be swapped out.

## Layout

```
AI_IN_CYBER/
├── run_all.py                 # end-to-end pipeline
├── src/
│   ├── config.py              # classes, features, MITRE map, attacker constraints
│   ├── data_generator.py      # enterprise telemetry simulator (raw logs incl. hard negatives)
│   ├── ingest.py              # schema validation + HMAC pseudonymisation
│   ├── features.py            # 27-feature engineering
│   ├── models.py              # RandomForest, IsolationForest, Autoencoder (NumPy)
│   ├── alerting.py            # risk fusion, severity, SOAR playbooks
│   ├── xai.py                 # Shapley values, permutation importance, narratives
│   ├── adversarial.py         # evasion attack, adversarial training, poisoning
│   ├── metrics.py, plots.py
├── data/raw/                  # generated logs (flows, dns, auth, endpoint, windows, users)
├── data/processed/            # feature matrix (features.csv / .npz)
├── outputs/
│   ├── metrics.json           # every reported number
│   ├── alerts.json            # all alerts with explanations + response actions
│   ├── xai_alert_explanation.md
│   └── figures/               # architecture, confusion matrix, importance, XAI, adversarial, zero-day
└── report/
    ├── report_template.md     # report source with {{metric}} placeholders
    ├── build_report.py
    ├── Capstone_Report.md
    └── Capstone_Report.docx
```
