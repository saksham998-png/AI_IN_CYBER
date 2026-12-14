# AI-Based Threat Detection and Prevention System (AI-TDPS) for a Mid-Sized Enterprise

**Capstone Project: AI in Cyber Security Lab** (120 marks)

**Student name:** Saksham Kumar

**Roll number:** 2301730151

**Course:** AI in Cyber Security Lab

**Date:** December 2026

<!-- pagebreak -->

## Rubric coverage map

| Assessment requirement | Where it is answered | Evidence produced by the prototype |
|---|---|---|
| Executive summary: scope, objectives, key design decisions | Section 1 | - |
| Threat model: top-5 threats with justification | Section 2 | 5 attack classes simulated and detected |
| Identify the attack type and propose an AI/ML detection strategy | Section 3 | Hybrid RF + Isolation Forest + Autoencoder |
| System architecture: ingestion, feature engineering, ML/DL models, alerting, response | Section 4 | `src/ingest.py`, `src/features.py`, `src/models.py`, `src/alerting.py` |
| Engineered features and why | Section 5 | 27 features, permutation importance |
| Prototype evaluation | Section 6 | `outputs/metrics.json`, figures |
| Adversarial attacks on the system and one mitigation | Section 7 | Evasion + poisoning experiments, adversarial training |
| XAI explanation of an alert for a non-technical stakeholder | Section 8 | Shapley explanation, plain-English alert |
| One ethical or privacy concern | Section 9 | HMAC pseudonymisation in ingestion |

<!-- pagebreak -->

## 1. Executive Summary

**Context.** The organisation is a typical mid-sized enterprise: about 1,000 employees, roughly 1,200 endpoints, a hybrid estate (Microsoft 365 / Entra ID identity, on-premises Windows file servers, a VPN for remote staff, a few internet-facing web applications) and a small security team of 3–5 people with no 24×7 SOC. Companies of this size are attractive targets because they hold valuable data but cannot staff a large SOC. Their main constraint is analyst time, not data.

**Scope.** AI-TDPS is a behaviour-based detection and response layer that sits on top of telemetry the enterprise already collects: firewall/NetFlow records, DNS logs, identity-provider (IdP) and VPN authentication logs, and EDR endpoint events. It detects the five threats in Section 2, scores and explains every alert, and starts graded automated containment. Email-content scanning, OT/ICS networks and physical security are out of scope.

**Objectives.**

1. Detect the top-5 threats with **≥ 95% detection rate** at a **false-positive rate (FPR) of ≤ 5%**, measured per 15-minute entity window.
2. Detect **previously unseen (zero-day) attack behaviour** that has no labelled examples.
3. Explain every alert in terms an analyst *and* a non-technical manager can act on.
4. Shorten time-to-contain with automated, risk-graded response, while keeping humans in control of disruptive actions.
5. Stay robust to adversaries who deliberately try to fool the ML, and respect employee privacy by design.

**Key design decisions.**

| # | Decision | Rationale |
|---|---|---|
| D1 | **Hybrid detection**: a supervised Random Forest for known attacks plus two unsupervised anomaly detectors (Isolation Forest, deep autoencoder) trained only on benign behaviour | Supervised models are precise on known patterns but blind to new ones; anomaly models cover zero-days. The prototype shows this directly (Section 6.4). |
| D2 | **Behavioural metadata, not content**: 27 features per 15-minute host/user window | Works on encrypted traffic, needs no payload inspection, and is privacy-friendly. |
| D3 | **Risk fusion** (0.75 × P(attack) + 0.25 × anomaly percentile) with severity bands mapped to MITRE ATT&CK | One score for analysts to triage by, which reduces alert fatigue. |
| D4 | **Explainability built in**: Shapley values for every alert, rendered as plain English | Analysts need to know why an alert fired, and managers need to approve actions with confidence. |
| D5 | **Graded automation**: low-impact actions run automatically; disruptive ones (host isolation, session suspension) need analyst approval unless the alert is CRITICAL with ≥ 90% confidence | Balances speed of response against the business cost of false positives. |
| D6 | **Adversarial hardening**: adversarial training, ensemble defence-in-depth, and label-sanitisation against poisoning | Attackers adapt to ML-based defences. |
| D7 | **Privacy by design**: keyed HMAC pseudonymisation at ingestion, data minimisation, retention limits | Employee monitoring is lawful only if it is proportionate (Section 9). |

**Headline results** (working prototype, {{dataset.windows|int}} labelled windows built from {{ingestion.flows\.csv.rows|int}} flow records and about 0.8 M other log events, held-out test set):

- Random Forest macro-F1 **{{rf.macro_f1|f3}}**. Binary ROC-AUC **{{rf.binary_auc|f3}}**.
- Fused risk score: **{{hybrid.at_alert_threshold.detection_rate|pct}} detection** at **{{hybrid.at_alert_threshold.false_positive_rate|pct}} FPR** (alert threshold: risk ≥ 50), which meets detection objective 1.
- **Zero-day test:** with ransomware removed from training, the classifier alone detected **{{zero_day.rf_only_detects|pct}}** of ransomware windows. The hybrid system detected **{{zero_day.hybrid_detects|pct}}**.
- **Adversarial robustness:** a query-based evasion attacker bypassed the undefended classifier **{{adversarial.evasion_rate_baseline_rf|pct}}** of the time. With adversarial training and anomaly fusion this fell to **{{adversarial.evasion_rate_hardened_hybrid|pct}}**.

<!-- pagebreak -->

## 2. Threat Model

### 2.1 Assets, adversaries and assumptions

- **Critical assets:** customer and employee personal data (CRM, HR), intellectual property on file shares, finance/ERP systems, M365 mailboxes, and the availability of file servers and endpoints.
- **Adversaries:** (a) financially motivated cyber-criminals and ransomware affiliates, which are the most likely; (b) initial-access brokers who sell stolen credentials; (c) malicious or negligent insiders; (d) opportunistic automated attackers (botnets doing credential stuffing).
- **Attack surface:** internet-facing VPN/RDP/SSO portals, employee email (phishing), endpoints, internal SMB file shares, and outbound internet/DNS.
- **Assumptions:** logs from the four telemetry sources arrive within about 2 minutes. The attacker cannot tamper with the logging pipeline itself, which is protected by separate integrity controls. The attacker may know that an ML detector is in use and may probe it (Section 7).

### 2.2 Top-5 threats and justification

The selection uses three criteria: **(1) likelihood** for a mid-sized enterprise, based on industry breach reports; **(2) business impact**; **(3) suitability for AI/ML**, meaning the threat shows up as behaviour that static rules or signatures miss.

| # | Threat (MITRE ATT&CK) | Likelihood | Impact | Why it is in the top 5 | Why AI/ML helps |
|---|---|---|---|---|---|
| 1 | **Ransomware**: encryption and lateral spread over SMB (T1486, T1490, T1021.002) | High | Critical | Ransomware/extortion appears in roughly a third of breaches in the Verizon DBIR 2024. Mid-sized firms are hit hard because they cannot absorb weeks of downtime. | New strains have no signatures, but the *behaviour* is stable: mass high-entropy writes, extension renames, shadow-copy deletion, SMB fan-out. |
| 2 | **Phishing-led account takeover**: stolen credentials and MFA fatigue (T1566, T1078, T1621) | Very high | High | Phishing and stolen credentials are consistently the leading initial-access vectors in the DBIR. A compromised M365 account leads to business-email compromise and data theft. | A login using valid credentials looks legitimate to rules. Detection needs per-user baselines: new country or device, impossible travel, push-denial bursts, off-hours use. |
| 3 | **Malware command-and-control (C2) beaconing** (T1071.001, T1573, T1568.002) | High | High | C2 is the foothold every hands-on-keyboard intrusion (including ransomware) depends on. Catching it early stops the kill chain before impact. | C2 traffic is encrypted, so content inspection does not work. Timing periodicity, destination concentration and DGA-like domains are statistical signals. |
| 4 | **Data exfiltration**: HTTPS upload, DNS tunnelling, low-and-slow (T1041, T1567, T1048.003) | Medium-high | Critical | Double-extortion ransomware and insiders steal data before or without encryption. Breach cost is driven by records lost (the IBM *Cost of a Data Breach 2024* puts the global average around USD 4.9 M). | Volume, direction asymmetry, DNS label entropy and timing deviate from per-host baselines. Fixed thresholds cause too many false positives with legitimate backups. |
| 5 | **Brute force, password spraying and credential stuffing** against VPN/RDP/SSO (T1110) | Very high (constant) | Medium-High | Internet-facing login portals are attacked continuously. One success provides the initial access for threats 1–4. | Spraying stays under per-account lockout thresholds. Multi-feature models (fail ratio × distinct usernames × source) catch slow and distributed attempts. |

These five threats are **links in one kill chain**: credential attack (5) or phishing (2) gives access, then C2 (3) gives control, then exfiltration (4) and ransomware (1) cause the damage. Detecting at several links gives defence in depth: if one stage is missed, the next one can still be caught.

**Explicitly out of scope:** DDoS (handled by the ISP or CDN), web-application exploits (handled by the WAF), and supply-chain compromise of software updates (partly covered when it produces C2 behaviour).

<!-- pagebreak -->

## 3. Focal Attack Type and AI/ML Detection Strategy

### 3.1 Attack type

The design covers all five threats. The **focal attack used for the deep-dive analysis is malware command-and-control (C2) beaconing that leads to data exfiltration**. This is the "silent middle" of an intrusion: after initial access, an implant (for example a Cobalt Strike-style beacon) checks in with an attacker server on a timer, receives commands, and later stages and uploads stolen data. It is an important focus because:

- the traffic is **encrypted (HTTPS/8443) or hidden in DNS**, so signature IDS and content inspection see nothing malicious;
- destinations are **new, short-lived domains or IPs**, so reputation blocklists lag behind;
- attackers deliberately **add jitter, slow down, and work during business hours** to blend in. This makes it the attack type most exposed to adversarial ML (Section 7);
- it is the **last chance to stop an attack before impact** (encryption or a public leak).

### 3.2 Detection strategy

C2 and exfiltration are **behavioural and statistical** in nature, so the strategy is a three-layer hybrid ML design:

1. **Supervised multi-class classifier (Random Forest, 80 trees).** It learns the shape of known attack behaviour from labelled data: red-team exercises, public datasets such as CIC-IDS2017/UNSW-NB15, and confirmed incidents. Random Forests suit this job: they handle mixed-scale tabular features without normalisation, are robust to noisy features, give calibrated-enough probabilities, train fast enough to retrain weekly, and support exact or approximate Shapley explanations. Class weights are balanced because attacks are rare.
2. **Unsupervised anomaly detection trained only on benign behaviour.**
   - *Isolation Forest*: isolates points that are easy to separate from normal behaviour. It is fast and needs no labels.
   - *Deep autoencoder* (27-16-6-16-27 MLP): learns to reconstruct normal behaviour, so a high reconstruction error means "never seen anything like this". It captures non-linear relationships between features.
   These layers cover **novel attack families** for which no labels exist.
3. **Risk fusion and context.** A single 0–100 score combines the classifier's attack probability (weight 0.75) and the anomaly percentile against the benign baseline (weight 0.25). Any behaviour more extreme than 99.5% of the baseline is raised to at least MEDIUM, even if the classifier does not recognise it. The score maps to severity bands and ATT&CK techniques.

**Why not deep learning everywhere?** Sequence models (LSTM/Transformer on raw flow sequences) are a valid extension for beacon detection. For a mid-sized enterprise, however, tree ensembles on engineered features give comparable accuracy on tabular security data, need far less data and compute, and are much easier to explain and audit. DL is used where it adds value: the autoencoder for anomaly detection.

**Per-threat strategy summary.**

| Threat | Primary signal family | Main detector | Backup detector |
|---|---|---|---|
| Ransomware | Endpoint write entropy, renames, shadow-copy deletion, SMB fan-out | RF | IF + AE (catches new strains: Section 6.4) |
| Account takeover | Identity: new geo/device, impossible travel, MFA denials | RF | AE |
| C2 beaconing (focal) | Periodicity (`beacon_cv`), destination concentration, DNS entropy | RF | Anomaly fusion (raises cost of evasion) |
| Exfiltration (focal) | Bytes out, out/in ratio, DNS TXT ratio and label length | RF | AE |
| Brute force / spraying | Auth fail ratio, attempts, distinct usernames | RF | IF |

<!-- pagebreak -->

## 4. System Architecture

![Figure 1 - AI-TDPS end-to-end pipeline](../outputs/figures/architecture.png)

### 4.1 Data ingestion

| Source | Collector (production) | Fields used | Volume estimate |
|---|---|---|---|
| Firewall / NetFlow / Zeek `conn.log` | Zeek sensors on core switch SPAN, firewall syslog, then Fluent Bit | src/dst IP, port, bytes in/out, duration, timestamp | ~2–4 k events/s |
| DNS resolver logs | Windows DNS analytic log / Zeek `dns.log` | query name, qtype, client | ~1–2 k events/s |
| IdP / VPN authentication | Entra ID sign-in logs (Graph API), VPN RADIUS | user, result, country, device ID, MFA result | ~20–50 events/s |
| EDR endpoint events | Sysmon / Defender for Endpoint (file create, rename, process) | event type, file entropy, command line | ~3–6 k events/s |
| Identity baseline | AD/HR system | home country, registered devices | daily sync |

Events go to **Kafka topics** (one per source, 7-day buffer) and then through an **ingestion service** (`src/ingest.py` in the prototype) that:

1. **validates the schema** and rejects malformed rows, counting them for data-quality monitoring;
2. **normalises timestamps** and removes duplicates;
3. **pseudonymises identities**: usernames and hostnames are replaced by `HMAC-SHA256(secret_key, identity)` tokens *before* storage. The same person always maps to the same token, so behavioural baselines still work, but nobody without the key (held in a vault by the IR lead) can see who it is (Section 9);
4. writes to a **raw data lake** (90-day retention) and to the **streaming feature job**.

In the prototype, ingestion processed {{ingestion.flows\.csv.rows|int}} flow, {{ingestion.dns\.csv.rows|int}} DNS, {{ingestion.auth\.csv.rows|int}} authentication and {{ingestion.endpoint\.csv.rows|int}} endpoint events, with {{ingestion.flows\.csv.rejected|int}} rejected rows.

### 4.2 Feature engineering

A streaming job (Spark Structured Streaming or Flink in production; `src/features.py` in the prototype) groups events into **15-minute tumbling windows per entity (host and its user)** and computes the **27 behavioural features** described in Section 5. The features go to a **feature store** with an online store for real-time scoring and an offline store for training, so training and serving use the same feature code and do not drift apart.

### 4.3 ML/DL models

| Model | Type | Trained on | Output | Prototype setting |
|---|---|---|---|---|
| Random Forest | Supervised, multi-class (6 classes) | Labelled windows (balanced class weights) | P(class) | 80 trees, depth 14, √d features per split |
| Isolation Forest | Unsupervised | Benign windows only | Anomaly score | 200 trees, sub-sample 256 |
| Deep autoencoder | Unsupervised DL | Benign windows only (log + z-score) | Reconstruction error | 27-16-6-16-27, tanh, Adam, 80 epochs |

All three are implemented from scratch in NumPy in the prototype. scikit-learn and SciPy were blocked on the build machine by an application-control policy, so the classes follow scikit-learn's `fit`/`predict_proba`/`score_samples` API and can be swapped for scikit-learn, XGBoost or PyTorch in production without changing the pipeline. Models are versioned in a **model registry (MLflow)** with champion/challenger promotion.

### 4.4 Alerting

1. **Risk fusion:** `risk = 100 × (0.75 × P(attack) + 0.25 × anomaly_percentile)`, with an anomaly-only floor of 55 for extreme outliers.
2. **Severity:** CRITICAL ≥ 85, HIGH ≥ 70, MEDIUM ≥ 50 (SOC alert); LOW 35–50 is logged for threat hunting only.
3. **Enrichment:** MITRE ATT&CK techniques, asset criticality, and a **Shapley-value explanation** with a plain-English summary (Section 8).
4. **Delivery:** the alert is written as JSON to the SIEM (Microsoft Sentinel / Elastic) and a ticket is opened. CRITICAL alerts page the on-call responder.

On the test set the system raised **{{alerts_generated|int}} alerts** (CRITICAL {{hybrid.severity_counts.CRITICAL|int}}, HIGH {{hybrid.severity_counts.HIGH|int}}, MEDIUM {{hybrid.severity_counts.MEDIUM|int}}) and logged {{hybrid.severity_counts.LOW|int}} LOW events for hunting. Every alert is stored in `outputs/alerts.json`.

### 4.5 Response (prevention)

The **SOAR layer** (`src/alerting.py`) maps each threat class to a playbook. **Graded automation** is the main safety control: non-disruptive actions run automatically, while disruptive actions wait for analyst approval unless the alert is CRITICAL *and* model confidence is at least 90%.

| Threat | Playbook actions (AUTO = automatic, APPROVAL = analyst must approve unless CRITICAL with ≥ 90% confidence) |
|---|---|
| Ransomware | Isolate host via EDR (APPROVAL); kill process tree and block hash (AUTO); block SMB from host (APPROVAL); snapshot file shares (AUTO); page IR on-call (AUTO) |
| C2 beaconing | Sinkhole domain and block IP at perimeter (AUTO); isolate host (APPROVAL); collect memory image (AUTO); open ticket (AUTO) |
| Data exfiltration | Block destination/domain (AUTO); suspend sessions (APPROVAL); notify the Data Protection Officer for breach assessment (AUTO); open ticket (AUTO) |
| Account takeover | Revoke sessions and tokens (AUTO); force password + MFA reset (AUTO); conditional-access block (APPROVAL); notify user out-of-band (AUTO) |
| Brute force | Block source IP (AUTO); progressive lockout + CAPTCHA (AUTO); hunt for successful logins (AUTO); open ticket (AUTO) |
| Unknown anomaly | Route to Tier-2 for threat hunt (AUTO); raise EDR logging (AUTO) |

Across the test alerts, {{auto_vs_approval.AUTO|int}} actions ran automatically and {{auto_vs_approval.PENDING_ANALYST_APPROVAL|int}} were queued for approval.

### 4.6 Feedback loop and MLOps

- Analyst verdicts (true positive, false positive, benign-true-positive) go back as **labels** for weekly retraining.
- **Drift monitoring:** the Population Stability Index on each feature and on the score distribution. Retraining is triggered when PSI > 0.2.
- **Pre-release gate:** each candidate model must pass the adversarial test suite in Section 7 and must not increase FPR on a frozen benign benchmark.
- **Governance:** model cards, access logging, and the DPIA described in Section 9.

<!-- pagebreak -->

## 5. Feature Engineering

### 5.1 Design principles

- **Behaviour, not content.** Every feature is metadata: counts, ratios, timing, entropy. This works on encrypted traffic and limits the privacy intrusion.
- **Entity windows.** 15 minutes is long enough to see beacon periodicity (several check-ins) and short enough for fast detection.
- **Ratios and shape, not only volume.** Ratios (out/in, fail ratio, share to the top destination) generalise across busy and quiet hosts better than raw counts do.
- **Costly to fake.** Features are chosen so that evading them costs the attacker something: slower exfiltration, a noisier beacon, or abandoning encryption at scale (Section 7).
- **One feature, one story.** Each feature has a plain-English meaning so that the XAI layer can explain it (Section 8).

### 5.2 Feature catalogue (27 features)

| Group | Feature | How it is computed | Why it matters / threats it reveals |
|---|---|---|---|
| Network | `n_flows` | Connections in window | Scans, brute force, beacons all change connection volume |
| Network | `uniq_dst_ips`, `uniq_dst_ports` | Distinct destinations / services | Fan-out (ransomware, scanning) vs. concentration (C2) |
| Network | `bytes_out`, `bytes_in` | Total bytes sent / received | Exfiltration is upload-heavy; ATO mailbox sync is download-heavy |
| Network | `out_in_ratio` | bytes_out / (bytes_in + 1) | Normal browsing downloads more than it uploads; exfiltration inverts this |
| Network | `ext_dst_ratio` | Share of flows to non-RFC1918 IPs | Internal vs. internet-bound behaviour |
| Network | `mean_duration` | Mean flow duration | Beacons are short; bulk uploads are long |
| Network | **`beacon_cv`** | Minimum coefficient of variation of inter-arrival times over destinations with ≥ 4 flows | **Key C2 feature.** Humans are irregular (CV ≈ 1); timers are regular (CV ≈ 0) |
| Network | `top_dst_share` | Share of flows to the most-contacted destination | C2 and exfiltration concentrate on one endpoint |
| Network | `smb_fanout` | Distinct internal hosts on port 445 | Ransomware propagation and share encryption |
| DNS | `dns_queries` | Lookups in window | DNS tunnelling produces bursts |
| DNS | `dns_mean_entropy` | Mean Shannon entropy of the longest label | DGA and base32 tunnelling labels look random |
| DNS | `dns_max_qlen` | Longest query name | Tunnelling packs data into long labels |
| DNS | `dns_txt_ratio` | Share of TXT queries | TXT records carry tunnelled payloads |
| Identity | `auth_attempts`, `auth_fail_ratio` | Login attempts / share failed | Brute force and spraying |
| Identity | `uniq_usernames` | Distinct usernames tried | Password spraying / credential stuffing |
| Identity | `mfa_denied` | Rejected MFA pushes | MFA-fatigue attacks |
| Identity | `new_geo` | Successful login from a country other than the user's baseline | Account takeover |
| Identity | `impossible_travel` | ≥ 2 countries for the same user in one window | Account takeover |
| Identity | `new_device` | Successful login from an unregistered device | Account takeover |
| Context | `offhours` | Window outside 07:00–20:00 or at the weekend | Attackers favour nights and weekends |
| Endpoint | `file_write_rate` | File writes per minute | Mass encryption |
| Endpoint | `high_entropy_write_ratio` | Share of written files with entropy ≥ 7.5 bits/byte | Encrypted output (ransomware) |
| Endpoint | `ext_change_renames` | Renames that change the file extension | `.docx` becoming `.locked` |
| Endpoint | `shadow_copy_delete` | `vssadmin`/`wmic shadowcopy delete` seen | Inhibit recovery (T1490) |

### 5.3 Which features matter most

![Figure 2 - Global permutation importance on the validation set](../outputs/figures/feature_importance.png)

Permutation importance measures how much macro-F1 drops when one feature's values are shuffled. The identity feature `new_geo` ranks highest because account takeover depends on it. Then come the C2 and exfiltration features (`uniq_dst_ips`, `top_dst_share`, `beacon_cv`, `out_in_ratio`, `ext_dst_ratio`) and the ransomware feature `file_write_rate`. Some features that clearly matter, such as `smb_fanout` and `shadow_copy_delete`, score near zero here. This is a known limitation of permutation importance with **correlated features**: ransomware is flagged by several redundant signals, so shuffling one alone does not hurt. That redundancy is a strength, because an attacker must suppress every signal at once. It is also why the local Shapley explanations in Section 8 are used to explain individual alerts.

<!-- pagebreak -->

## 6. Prototype Implementation and Evaluation

### 6.1 Data

Real enterprise logs containing attacks cannot be shared, so the prototype uses a **telemetry simulator** (`src/data_generator.py`) that writes *raw* logs, not features. This means the full ingestion and feature pipeline is exercised. It simulates {{dataset.class_counts.benign|int}} benign windows and {{dataset.class_counts.ransomware|int}} windows for each attack class, across 250 hosts over 14 days.

To keep the test realistic, **{{dataset.hard_negative_windows|int}} benign windows are "hard negatives"**: legitimate activity that looks like an attack. These are nightly backup jobs (which look like exfiltration), IT admin scans (ransomware-like SMB fan-out), software-update heartbeats (C2-like periodicity), travelling staff (foreign logins), new-device enrolment, forgotten passwords, and users compressing archives (high-entropy writes). Attack variants include low-and-slow exfiltration, DNS tunnelling, jittered beacons, and slow password spraying.

The data split is stratified 60/20/20: {{split.train|int}} training, {{split.validation|int}} validation and {{split.test|int}} test windows.

### 6.2 Supervised classifier results (test set)

| Class | Precision | Recall | F1 |
|---|---|---|---|
| Benign | {{rf.per_class.benign.precision|f3}} | {{rf.per_class.benign.recall|f3}} | {{rf.per_class.benign.f1|f3}} |
| Brute force | {{rf.per_class.brute_force.precision|f3}} | {{rf.per_class.brute_force.recall|f3}} | {{rf.per_class.brute_force.f1|f3}} |
| Account takeover | {{rf.per_class.account_takeover.precision|f3}} | {{rf.per_class.account_takeover.recall|f3}} | {{rf.per_class.account_takeover.f1|f3}} |
| C2 beaconing | {{rf.per_class.c2_beacon.precision|f3}} | {{rf.per_class.c2_beacon.recall|f3}} | {{rf.per_class.c2_beacon.f1|f3}} |
| Data exfiltration | {{rf.per_class.data_exfiltration.precision|f3}} | {{rf.per_class.data_exfiltration.recall|f3}} | {{rf.per_class.data_exfiltration.f1|f3}} |
| Ransomware | {{rf.per_class.ransomware.precision|f3}} | {{rf.per_class.ransomware.recall|f3}} | {{rf.per_class.ransomware.f1|f3}} |
| **Macro average** | | | **{{rf.macro_f1|f3}}** |

Accuracy is {{rf.accuracy|pct}}. Attack-vs-benign ROC-AUC is {{rf.binary_auc|f3}} and average precision is {{rf.binary_ap|f3}}.

![Figure 3 - Random Forest confusion matrix (test set)](../outputs/figures/confusion_matrix.png)

The remaining errors are concentrated where expected. Jittered or slow beacons (300-second interval, so only about 3 check-ins per window) are confused with benign traffic. Benign backup jobs are sometimes mistaken for exfiltration. These are the same weaknesses an adversary would target (Section 7).

### 6.3 Anomaly detectors and fused risk score

| Detector | ROC-AUC | Detection at 1% benign FPR |
|---|---|---|
| Isolation Forest (unsupervised) | {{anomaly.isolation_forest.auc|f3}} | {{anomaly.isolation_forest.at_99pct_benign.detection_rate|pct}} |
| Autoencoder (unsupervised DL) | {{anomaly.autoencoder.auc|f3}} | {{anomaly.autoencoder.at_99pct_benign.detection_rate|pct}} |
| Random Forest (supervised) | {{rf.binary_auc|f3}} | - |
| **Fused risk score (deployed)** | **{{hybrid.auc|f3}}** | **{{hybrid.at_alert_threshold.detection_rate|pct}} at {{hybrid.at_alert_threshold.false_positive_rate|pct}} FPR** |

![Figure 4 - Isolation Forest anomaly scores, benign vs. attack windows](../outputs/figures/anomaly_scores.png)

The unsupervised models alone catch the "loud" attacks very well (brute force and ransomware: 100% for both models; account takeover: {{anomaly.autoencoder.per_class_detection.account_takeover|pct}} for the autoencoder). They miss most C2 ({{anomaly.autoencoder.per_class_detection.c2_beacon|pct}}) because a beacon is *low-volume* and does not look unusual in aggregate. This is why the supervised layer is needed for the focal attack.

The fused score detects: brute force {{hybrid.per_class_detection.brute_force|pct}}, account takeover {{hybrid.per_class_detection.account_takeover|pct}}, C2 {{hybrid.per_class_detection.c2_beacon|pct}}, exfiltration {{hybrid.per_class_detection.data_exfiltration|pct}}, ransomware {{hybrid.per_class_detection.ransomware|pct}}.

**Where the false positives come from.** The FPR is only {{hybrid.normal_benign_fpr|pct}} on ordinary benign windows but {{hybrid.hard_negative_fpr|pct}} on hard negatives:

| Hard-negative scenario | Alert rate |
|---|---|
| Nightly backup job (looks like exfiltration) | {{hybrid.fpr_by_hard_negative.backup_job|pct}} |
| Software-update heartbeat (looks like C2) | {{hybrid.fpr_by_hard_negative.updater_heartbeat|pct}} |
| Archive compression (looks like ransomware writes) | {{hybrid.fpr_by_hard_negative.archive_compress|pct}} |
| Forgotten password (looks like brute force) | {{hybrid.fpr_by_hard_negative.forgot_password|pct}} |
| IT admin SMB scan (looks like ransomware spread) | {{hybrid.fpr_by_hard_negative.it_admin_scan|pct}} |
| Travelling user (looks like account takeover) | {{hybrid.fpr_by_hard_negative.traveling_user|pct}} |
| New-device enrolment (looks like account takeover) | {{hybrid.fpr_by_hard_negative.new_device_enrolment|pct}} |

Backup jobs cause most of the false positives. Behaviourally, a 1 GB upload at 2 a.m. *is* indistinguishable from exfiltration. The fix is **context, not a better model**: an allow-list of sanctioned backup destinations from the CMDB, used as a feature or a suppression rule, and analyst feedback marking these as "benign true positive". This is part of the deployment plan.

### 6.4 Zero-day simulation: why the hybrid design matters

To test decision D1, the Random Forest was **retrained with every ransomware example removed** and then tested on ransomware windows.

![Figure 5 - Detecting an unseen attack family](../outputs/figures/zero_day.png)

| Detector | Unseen ransomware detected |
|---|---|
| Random Forest alone | {{zero_day.rf_only_detects|pct}} |
| Isolation Forest | {{zero_day.isolation_forest_detects|pct}} |
| Autoencoder | {{zero_day.autoencoder_detects|pct}} |
| **Hybrid fused risk** | **{{zero_day.hybrid_detects|pct}}** |

The supervised model labelled every unseen ransomware window as benign, because it can only recognise what it was taught. The anomaly layer caught all of them, and the fusion rule turned them into "unknown anomaly" alerts for analyst triage. This is the strongest evidence for the hybrid architecture.

<!-- pagebreak -->

## 7. Adversarial Attacks Against the System and Mitigation

### 7.1 How adversaries could compromise AI-TDPS

| Attack | How it would work against this system | Impact |
|---|---|---|
| **Evasion (inference time)** | The attacker reshapes behaviour to look benign: adds jitter to the beacon (raising `beacon_cv`), sends decoy traffic to popular sites (lowering `top_dst_share`), exfiltrates more slowly, uses dictionary-word domains instead of random DGA names, and operates during business hours. | Attacks pass undetected. This is the main risk. |
| **Data poisoning (training time)** | An insider or compromised analyst account marks real C2 alerts as "false positive", or the attacker runs low-level malicious activity for weeks so it enters the "benign" baseline used by the anomaly models. | The model learns that the attack is normal. |
| **Model extraction / oracle probing** | The attacker observes which actions trigger containment and learns the decision boundary. | Makes evasion more efficient. |
| **Alert flooding** | The attacker deliberately triggers many low-quality alerts to exhaust the analysts. | Real alerts are missed. |
| **Pipeline tampering** | The attacker disables the EDR agent or drops logs. | The model is blind. Mitigated by separate agent-health monitoring. |

### 7.2 Experiment 1: evasion attack

**Attacker model.** A query-based, black-box attacker who can observe the detector's verdict. Starting from real C2 and exfiltration windows, a greedy search changes one behaviour at a time, moving the attacker-controllable features toward benign values until the window is classified benign (`src/adversarial.py`). Constraints keep the attack *functional*:

- the beacon can only become noisier;
- exfiltration can slow down by at most 10×;
- decoy traffic can only be added, not removed;
- derived features are recomputed so the result stays consistent (`out_in_ratio` is recalculated from bytes).

Identity and endpoint features are not under the attacker's control.

**Result.**

![Figure 6 - Evasion success before and after mitigation](../outputs/figures/adversarial_evasion.png)

| Defence | Evasion success ({{adversarial.attacked_samples|int}} attack windows) |
|---|---|
| Baseline Random Forest | **{{adversarial.evasion_rate_baseline_rf|pct}}** |
| Baseline RF + anomaly fusion | {{adversarial.evasion_rate_baseline_hybrid|pct}} |
| Adversarially trained RF (attacker re-optimises against the new model) | {{adversarial.evasion_rate_hardened_rf|pct}} |
| **Adversarially trained RF + anomaly fusion (deployed)** | **{{adversarial.evasion_rate_hardened_hybrid|pct}}** |

An undefended classifier is completely evadable by a patient attacker. Mostly this needed only decoy destinations (`uniq_dst_ips` was changed in {{adversarial.features_most_manipulated.uniq_dst_ips|pct0}} of evasions), longer connections, and spreading traffic away from one endpoint. This is a realistic warning: **a high clean-data F1 score says nothing about robustness.**

### 7.3 Mitigation: adversarial training with defence in depth

The chosen mitigation is **adversarial training**. Evasive variants of the training-set C2 and exfiltration windows are generated with the same attack, **added back with their true labels**, and the model is retrained. This was done for two rounds; the evasion rate on the training data fell from {{adversarial.train_time_evasion_history.0|pct}} to {{adversarial.train_time_evasion_history.1|pct}} between rounds. The hardened model learns that "many decoy destinations + some periodicity + sustained upload" is still C2, even when no single feature is extreme.

It is combined with **ensemble defence in depth**: to evade the deployed system, the attacker must fool the supervised model *and* stay within the benign envelope of two anomaly detectors. Pushing features toward benign values in one model tends to create unusual feature *combinations* that the autoencoder notices.

Results were measured against an **adaptive attacker** who re-runs the attack against the hardened model:

- evasion fell from **{{adversarial.evasion_rate_baseline_rf|pct}} to {{adversarial.evasion_rate_hardened_hybrid|pct}}**;
- clean macro-F1 stayed at {{adversarial.hardened_macro_f1_clean|f3}}, compared with {{rf.macro_f1|f3}} for the baseline;
- the cost is a higher FPR ({{adversarial.hardened_fpr_clean|pct}} vs. {{hybrid.at_alert_threshold.false_positive_rate|pct}}), because the decision boundary moves closer to benign traffic. This is the well-known robustness-accuracy trade-off, and it is managed with the backup allow-listing described in Section 6.3.

### 7.4 Experiment 2: label-flip poisoning

{{poisoning.flipped_labels|int}} C2 training labels (40%) were flipped to "benign" to simulate a malicious insider. C2 recall dropped from {{poisoning.c2_recall_clean|pct}} to {{poisoning.c2_recall_poisoned|pct}}.

As a mitigation, **cross-validated label-disagreement filtering** was used. Each benign-labelled sample is scored by a model trained on the other folds. If that model is confident the sample is an attack, the sample is quarantined for review instead of being used for training. This removed {{poisoning.poisoned_samples_removed|int}} of the {{poisoning.flipped_labels|int}} poisoned samples (and {{poisoning.genuine_benign_removed|int}} genuine benign samples, which go to analyst review) and recovered C2 recall to {{poisoning.c2_recall_after_sanitisation|pct}}.

Operational controls complete this defence: two-person review for relabelling, an immutable audit trail of label changes, and training only on verdicts from authorised analysts.

### 7.5 Further hardening (production)

- **Problem-space robust features** that are costly to manipulate: destination domain age and reputation, TLS certificate and JA3/JA4 fingerprints, and persistence of a beacon across many windows (an attacker cannot add jitter for days without slowing their own operation).
- **Randomised feature subsets and thresholds** per deployment (moving-target defence), plus rate limiting of observable responses to slow down oracle probing.
- **Red-team gate:** every model release must pass the adversarial suite in `src/adversarial.py`.

<!-- pagebreak -->

## 8. Explainable AI: Explaining an Alert to a Non-Technical Stakeholder

### 8.1 Technique

AI-TDPS explains every alert with **Shapley values**, the same quantity that SHAP's KernelExplainer estimates. They are computed here by Monte-Carlo permutation sampling (120 permutations against 100 benign reference windows, `src/xai.py`). A Shapley value answers: *"how many percentage points did this feature add to (or remove from) the model's confidence, compared with an average benign device?"*

The method has three useful properties for a security audience:

- **Model-agnostic:** the same explanation method works for the Random Forest or any replacement model.
- **Additive and faithful:** the contributions sum exactly to the difference between this alert's score and the baseline. For the showcase alert, the baseline is {{xai_showcase.base_value|pct}}, the sum of contributions is +{{xai_showcase.sum_phi|pct}}, and the model output is {{xai_showcase.confidence|pct}}, so the explanation fully accounts for the score.
- **Translatable:** each feature has a plain-English name and a "why it matters" sentence. The narrative generator selects the top contributors, compares each value to a typical device, and is direction-aware: a feature that pushed the score up while having a *normal* value is described honestly as "not alarming on its own".

Two audiences are served from the same explanation:

1. **SOC analyst:** the full Shapley bar chart, raw feature values, ATT&CK mapping and playbook (Figure 7).
2. **Non-technical stakeholder** (business owner of the device, a line manager approving isolation, or an executive): a short narrative with no jargon, stating what happened, why it matters, what is being done, and what is needed from them.

### 8.2 Worked example: alert {{xai_showcase.alert_id}} (C2 beaconing, {{xai_showcase.severity}})

![Figure 7 - Shapley explanation of alert (analyst view)](../outputs/figures/xai_alert_explanation.png)

**Stakeholder view**, generated automatically by the pipeline (`outputs/xai_alert_explanation.md`):

<<STAKEHOLDER_EXPLANATION>>

### 8.3 How the conversation with the stakeholder goes

A manager receives the explanation above in the ticket or email and asks: *"Can you just tell me in one line?"* The analyst can answer from the explanation alone:

> "Your laptop has been checking in with an unknown internet server like clockwork, at almost perfectly regular intervals. People don't browse like that, but malware waiting for instructions does. We've cut it off from the network so nothing can spread or leak, and we're taking a copy of its memory to confirm. Please don't restart it; IT will contact you about a replacement laptop."

Good practice built into the design:

- **Lead with the action and the business impact**, not the model.
- Give **at most 3–4 reasons**, each with a comparison to normal ("typical device: 0.86").
- **State the confidence and the uncertainty honestly.** "90% confidence" means analysts still verify, and the "what argued against an attack" line shows that the system weighed the counter-evidence.
- **Never expose raw identities.** The alert uses the pseudonymous token, and re-identification goes through the IR lead (Section 9).
- **Allow a challenge:** the stakeholder can reply "this is expected" (for example a sanctioned backup job), and that feedback becomes a label.

<!-- pagebreak -->

## 9. Ethical and Privacy Concern: Employee Surveillance and Proportionality

### 9.1 The concern

AI-TDPS processes **behavioural data about identifiable employees**: when they log in, from which country and device, which servers they contact, and how many files they write. Even without content, this metadata can reveal very sensitive information, such as working patterns, travel, health-related absences, and union or whistle-blowing contacts. The main ethical risk is **function creep**: a security tool quietly becoming a **productivity or loyalty surveillance tool**, for example HR using `offhours` or `new_geo` to judge staff. This harms trust and autonomy, and it is likely **unlawful** under India's **Digital Personal Data Protection Act 2023** (purpose limitation, data minimisation, notice) and under the EU GDPR (Art. 5, Art. 25 privacy by design, Art. 35 DPIA) for any EU staff.

A related **fairness issue**: features such as `new_geo` and `offhours` will disproportionately flag employees who travel, work remotely across time zones, or work night shifts (often junior or caregiving staff). If alerts lead to disciplinary action, this becomes discriminatory.

### 9.2 Mitigations built into the design

| Principle | Control in AI-TDPS |
|---|---|
| **Purpose limitation** | Written policy: data is used *only* for security detection and response. HR and performance use is prohibited and contractually blocked. |
| **Data minimisation** | Metadata only: no email bodies, no file contents, no URLs beyond the domain, no keystrokes or screenshots. 27 aggregate features per 15 minutes instead of raw logs. |
| **Pseudonymisation (implemented)** | `src/ingest.py` replaces users and hosts with HMAC-SHA256 tokens at ingestion. Models, feature stores and analysts see only tokens such as `{{xai_showcase.host}}`. |
| **Controlled re-identification** | The HMAC key is held in a vault. Re-identification needs a CRITICAL/HIGH alert plus approval by the IR lead (two-person rule) and is logged. |
| **Retention limits** | Raw logs 90 days, features 12 months, alerts as required for incident records. Automatic deletion. |
| **Transparency** | Employee privacy notice explaining what is monitored and why. Works-council or employee-representative consultation. |
| **DPIA and oversight** | A Data Protection Impact Assessment before go-live, reviewed annually. A quarterly bias audit of alert rates by department, location and shift pattern. |
| **Human in the loop** | No automated action has HR consequences. Disruptive containment needs analyst approval except for high-confidence CRITICAL alerts. Explanations let staff contest an alert. |

The balance struck: the enterprise has a **legitimate interest** in detecting ransomware and data theft, which also protects employees' own data. That interest is met by the *least intrusive* means that still work (behavioural metadata, pseudonymised), with strict safeguards against wider use.

<!-- pagebreak -->

## 10. Limitations and Future Work

- **Synthetic data.** The simulator is realistic in structure, including hard negatives and evasive variants, but real traffic is messier. Next steps: validate on CIC-IDS2017 / UNSW-NB15 / LANL authentication data, then shadow-mode deployment on live telemetry for 4–6 weeks before enabling automated response.
- **Window independence.** Each 15-minute window is scored independently. A sequence model (LSTM/Transformer) or graph model across windows and hosts would catch slow multi-stage campaigns and lateral-movement chains.
- **Backup false positives.** These need asset context (CMDB allow-lists) and per-entity baselines (UEBA peer groups).
- **Feature-space attack.** The evasion attack works in feature space with problem-space constraints. A full problem-space attack (actually modifying an implant) would be the next red-team step.
- **Prototype models in NumPy.** These were built because scikit-learn and SciPy were blocked on the build machine. Production would use maintained libraries (scikit-learn/XGBoost, PyTorch, SHAP TreeExplainer for exact tree Shapley values).

## 11. Conclusion

AI-TDPS shows that a mid-sized enterprise can get strong, explainable and privacy-respecting threat detection from telemetry it already owns. The prototype meets every objective on held-out data:

- {{hybrid.at_alert_threshold.detection_rate|pct}} detection at {{hybrid.at_alert_threshold.false_positive_rate|pct}} FPR across the top-5 threats;
- full detection of an attack family it was never trained on;
- clear, faithful explanations that a non-technical manager can act on.

It also shows *honestly* where ML-based security breaks: an undefended model was evaded every time by a patient attacker. Adversarial training combined with anomaly-based defence in depth reduced that to {{adversarial.evasion_rate_hardened_hybrid|pct}}, at a measurable FPR cost. The lesson for deployment is that the model is one layer of a socio-technical system. Its value depends on context data, analyst feedback, red-team testing, and governance that keeps a security tool from becoming a surveillance tool.

## References

1. Verizon. *2024 Data Breach Investigations Report (DBIR).* 2024.
2. IBM Security & Ponemon Institute. *Cost of a Data Breach Report 2024.* 2024.
3. MITRE. *ATT&CK Enterprise Matrix*, https://attack.mitre.org (techniques T1110, T1566, T1078, T1621, T1071, T1573, T1568, T1041, T1048, T1567, T1486, T1490, T1021.002).
4. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). Isolation Forest. *IEEE ICDM.*
5. Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5–32.
6. Lundberg, S. M., & Lee, S.-I. (2017). A Unified Approach to Interpreting Model Predictions (SHAP). *NeurIPS.*
7. Štrumbelj, E., & Kononenko, I. (2014). Explaining prediction models and individual predictions with feature contributions. *Knowledge and Information Systems*, 41(3).
8. Goodfellow, I., Shlens, J., & Szegedy, C. (2015). Explaining and Harnessing Adversarial Examples. *ICLR.*
9. Apruzzese, G., et al. (2023). "Real Attackers Don't Compute Gradients": Bridging the Gap between Adversarial ML Research and Practice. *IEEE SaTML.*
10. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection Dataset (CIC-IDS2017). *ICISSP.*
11. Government of India. *Digital Personal Data Protection Act, 2023.*
12. European Union. *General Data Protection Regulation (EU) 2016/679*, Articles 5, 25, 35.
13. NIST. *AI 100-2 E2023: Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations.* 2024.

<!-- pagebreak -->

## Appendix A: Running the prototype

```
cd AI_IN_CYBER
pip install -r requirements.txt        # numpy, matplotlib, python-docx
python run_all.py --regen              # simulate telemetry, train, evaluate, attack, explain (~2-3 min)
python report/build_report.py          # rebuild this report from outputs/metrics.json
```

| Path | Contents |
|---|---|
| `src/data_generator.py` | Enterprise telemetry simulator (raw flows, DNS, auth, EDR logs) |
| `src/ingest.py` | Schema validation and HMAC pseudonymisation |
| `src/features.py` | 27-feature window engineering; anomaly-model transform |
| `src/models.py` | Random Forest, Isolation Forest, Autoencoder (NumPy) |
| `src/alerting.py` | Risk fusion, severity, MITRE mapping, SOAR playbooks |
| `src/xai.py` | Monte-Carlo Shapley values, permutation importance, plain-English narratives |
| `src/adversarial.py` | Evasion attack, adversarial training, poisoning demo |
| `outputs/metrics.json` | Every number quoted in this report |
| `outputs/alerts.json` | All generated alerts with explanations and response actions |
| `outputs/figures/` | Figures 1–7 |

## Appendix B: Example alert record (abridged)

```
{
  "alert_id": "{{xai_showcase.alert_id}}",
  "entity_host": "{{xai_showcase.host}}",
  "predicted_threat": "Malware C2 beaconing",
  "confidence": {{xai_showcase.confidence|f3}},
  "risk_score": {{xai_showcase.risk|f1}},
  "severity": "{{xai_showcase.severity}}",
  "mitre_attack": ["T1071.001 Web Protocols", "T1573 Encrypted Channel", "T1568.002 Domain Generation Algorithms"],
  "explanation": { "summary": "...", "reasons": [ {"feature": "beacon_cv", ...} ] },
  "response_actions": [ {"action": "Sinkhole C2 domain & block destination IP at perimeter", "mode": "AUTO"}, ... ]
}
```
