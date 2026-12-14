"""Risk fusion, alert generation and SOAR-style automated response (prevention layer)."""
import datetime as dt

import numpy as np

from .config import CLASSES, CLASS_DISPLAY, MITRE, SEVERITY_BANDS


def risk_score(p_benign, anomaly_pct):
    """Fuse supervised confidence with unsupervised anomaly percentile into 0-100.

    p_mal dominates (known attacks); the anomaly percentile (0-1, vs. benign baseline) lifts
    novel behaviour the classifier has never seen (zero-day cover).
    """
    p_mal = 1 - np.asarray(p_benign)
    a = np.asarray(anomaly_pct)
    risk = 100 * (0.75 * p_mal + 0.25 * a)
    # anomaly-only path: behaviour more extreme than 99.5% of the benign baseline is escalated
    # to at least MEDIUM even when the classifier does not recognise the pattern
    return np.where(a >= 0.995, np.maximum(risk, 55.0), risk)


def severity(score):
    for thr, name in SEVERITY_BANDS:
        if score >= thr:
            return name
    return None


PLAYBOOKS = {
    "ransomware": [("Isolate host from network via EDR", "isolate_host"),
                   ("Kill offending process tree & block hash", "kill_process"),
                   ("Disable SMB admin shares from this host at firewall", "block_smb"),
                   ("Snapshot affected file shares / trigger immutable backup", "snapshot"),
                   ("Page incident-response on-call", "page_ir")],
    "c2_beacon": [("Sinkhole C2 domain & block destination IP at perimeter", "block_ioc"),
                  ("Isolate host from network via EDR", "isolate_host"),
                  ("Collect memory image for forensics", "collect_forensics"),
                  ("Open incident ticket", "ticket")],
    "data_exfiltration": [("Block upload destination / DNS domain", "block_ioc"),
                          ("Suspend user's active sessions", "suspend_sessions"),
                          ("Notify Data Protection Officer (breach assessment)", "notify_dpo"),
                          ("Open incident ticket", "ticket")],
    "account_takeover": [("Revoke all sessions & refresh tokens", "revoke_sessions"),
                         ("Force password reset + MFA re-registration", "reset_credentials"),
                         ("Block sign-ins from source IP / country (conditional access)", "conditional_access"),
                         ("Notify user via out-of-band channel", "notify_user")],
    "brute_force": [("Block source IP at VPN / WAF", "block_ip"),
                    ("Enable progressive lockout + CAPTCHA on targeted service", "harden_auth"),
                    ("Check targeted accounts for any successful login", "hunt"),
                    ("Open incident ticket", "ticket")],
}
# actions that disrupt business -> need analyst approval unless CRITICAL with high confidence
DISRUPTIVE = {"isolate_host", "suspend_sessions", "block_smb", "conditional_access"}


def build_alert(meta, cls_idx, proba, risk, sev, explanation):
    cls = CLASSES[cls_idx]
    conf = float(proba[cls_idx])
    if cls == "benign":  # raised by the anomaly path only
        cls, conf = "unknown_anomaly", float(1 - proba[0])
    display = CLASS_DISPLAY.get(cls, "Unknown anomalous behaviour (possible zero-day)")
    if cls == "unknown_anomaly":
        acts = [{"action": "Route to Tier-2 analyst for threat hunt", "code": "triage", "mode": "AUTO"},
                {"action": "Increase logging verbosity on host (EDR)", "code": "raise_logging", "mode": "AUTO"}]
    else:
        acts = []
        for desc, code in PLAYBOOKS.get(cls, []):
            auto = (code not in DISRUPTIVE) or (sev == "CRITICAL" and conf >= 0.9)
            acts.append({"action": desc, "code": code, "mode": "AUTO" if auto else "PENDING_ANALYST_APPROVAL"})
    actions = acts
    return {
        "alert_id": f"AL-{meta['window_id']}",
        "time_utc": dt.datetime.fromtimestamp(meta["start_ts"], dt.timezone.utc).isoformat(),
        "entity_host": meta["host"], "entity_user": meta["user"],
        "predicted_threat": display, "threat_code": cls,
        "confidence": round(conf, 3), "risk_score": round(float(risk), 1), "severity": sev,
        "mitre_attack": MITRE.get(cls, ["Anomalous behaviour (unknown pattern)"]),
        "explanation": explanation,
        "response_actions": actions,
    }
