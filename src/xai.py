"""Explainable AI layer.

* shapley_values    - model-agnostic Monte-Carlo Shapley values (Strumbelj & Kononenko, 2014),
                      the same quantity SHAP's KernelExplainer estimates. Satisfies efficiency:
                      sum(phi) = f(x) - E[f(background)].
* permutation_importance - global feature importance.
* narrate           - converts the top Shapley contributions into a plain-English alert
                      explanation for non-technical stakeholders.
"""
import numpy as np

from .config import FEATURES, FEATURE_PLAIN, CLASS_DISPLAY


def shapley_values(f, x, background, n_perm=200, rng=None):
    rng = rng or np.random.default_rng(0)
    d = len(x)
    rows = np.empty((n_perm * (d + 1), d))
    perms = np.empty((n_perm, d), dtype=int)
    for p in range(n_perm):
        perm = rng.permutation(d)
        perms[p] = perm
        z = background[rng.integers(len(background))].copy()
        base = p * (d + 1)
        rows[base] = z
        for k, j in enumerate(perm):
            z[j] = x[j]
            rows[base + k + 1] = z
    out = f(rows).reshape(n_perm, d + 1)
    phi = np.zeros(d)
    for p in range(n_perm):
        phi[perms[p]] += np.diff(out[p])
    phi /= n_perm
    base_value = float(f(background).mean())
    return phi, base_value


def permutation_importance(predict, X, y, metric, n_repeats=3, rng=None):
    rng = rng or np.random.default_rng(0)
    base = metric(y, predict(X))
    imp = np.zeros(X.shape[1])
    for j in range(X.shape[1]):
        drops = []
        for _ in range(n_repeats):
            Xp = X.copy()
            Xp[:, j] = Xp[rng.permutation(len(X)), j]
            drops.append(base - metric(y, predict(Xp)))
        imp[j] = np.mean(drops)
    return imp, base


def _fmt(feat, v):
    if feat in ("bytes_out", "bytes_in"):
        for unit, div in (("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
            if v >= div:
                return f"{v / div:.1f} {unit}"
        return f"{v:.0f} bytes"
    if feat in ("new_geo", "impossible_travel", "new_device", "offhours", "shadow_copy_delete"):
        return "yes" if v >= 0.5 else "no"
    if feat in ("ext_dst_ratio", "top_dst_share", "auth_fail_ratio", "high_entropy_write_ratio", "dns_txt_ratio"):
        return f"{v * 100:.0f}%"
    if feat == "beacon_cv":
        return f"{v:.2f}"
    if feat in ("file_write_rate", "out_in_ratio", "dns_mean_entropy", "mean_duration"):
        return f"{v:.1f}"
    return f"{v:.0f}"


WHY = {
    "beacon_cv": "Normal computers contact servers irregularly; malware 'checks in' with its controller on a timer.",
    "top_dst_share": "An unusually large share of its traffic went to one single server.",
    "ext_dst_ratio": "An unusually large share of its traffic went to the internet.",
    "bytes_out": "It sent much more data out of the company than normal.",
    "out_in_ratio": "It uploaded far more than it downloaded - the reverse of normal browsing.",
    "dns_mean_entropy": "It looked up random-looking website names, typical of malware.",
    "dns_max_qlen": "Very long website look-ups can be used to smuggle data out.",
    "dns_txt_ratio": "Unusual TXT-type DNS look-ups are a known data-smuggling channel.",
    "smb_fanout": "It reached out to many colleagues' machines over file-sharing - how ransomware spreads.",
    "high_entropy_write_ratio": "Files were being rewritten in an encrypted-looking form.",
    "ext_change_renames": "Files were renamed to unfamiliar extensions, as ransomware does.",
    "shadow_copy_delete": "Someone tried to delete the backup snapshots used to recover files.",
    "auth_fail_ratio": "Almost all login attempts failed - typical of password guessing.",
    "auth_attempts": "There were far more login attempts than a person would make.",
    "uniq_usernames": "Many different usernames were tried from one place.",
    "mfa_denied": "The user rejected repeated MFA prompts - a sign of 'MFA fatigue' attacks.",
    "new_geo": "The login came from a country this user does not normally log in from.",
    "impossible_travel": "The account was used from two countries within minutes.",
    "new_device": "The login used a device never seen before for this user.",
    "offhours": "It happened outside normal business hours.",
    "n_flows": "It made an unusual number of network connections.",
    "file_write_rate": "Files were being written far faster than a person works.",
}


# direction in which a feature is suspicious; WHY text is only used when the value moves that way
SUSPICIOUS_DIR = {"beacon_cv": "low"}
CLASS_PHRASE = {
    "c2_beacon": "malware quietly 'phoning home' to an attacker",
    "data_exfiltration": "data being smuggled out of the company",
    "ransomware": "ransomware encrypting and spreading",
    "account_takeover": "a stolen account being used by someone else",
    "brute_force": "password-guessing attacks",
}


def _why(f, x, med, cls):
    direction = SUSPICIOUS_DIR.get(f, "high")
    is_susp = (x < med) if direction == "low" else (x > med)
    if is_susp and f in WHY:
        return WHY[f]
    rel = "lower" if x < med else "higher" if x > med else "the same as"
    return (f"On its own this is not alarming ({rel} than a typical device), but in combination with the "
            f"signals above it matches the typical pattern of {CLASS_PHRASE.get(cls, 'an attack')}.")


def narrate(x, phi, cls, prob, host_token, background, top_k=4, risk=None, severity=None):
    """Plain-English explanation for a non-technical stakeholder."""
    med = np.median(background, axis=0)
    order = np.argsort(-phi)
    reasons = []
    for j in order[:top_k]:
        if phi[j] <= 0:
            break
        f = FEATURES[j]
        val = _fmt(f, x[j])
        if f == "beacon_cv":
            val = ("very regular, like a timer" if x[j] < 0.3 else "irregular") + f" (timing variation {x[j]:.2f})"
        reasons.append({
            "feature": f, "plain": FEATURE_PLAIN[f].split(" (")[0], "value": val, "typical": _fmt(f, med[j]),
            "contribution_pct_points": round(float(phi[j]) * 100, 1),
            "why_it_matters": _why(f, x[j], med[j], cls),
        })
    against = [FEATURES[j] for j in np.argsort(phi)[:2] if phi[j] < -0.01]
    head = (f"Device {host_token} was flagged for possible **{CLASS_DISPLAY[cls]}** "
            f"(model confidence {prob * 100:.0f}%" + (f", risk score {risk:.0f}/100, severity {severity}" if risk is not None else "")
            + ").")
    lines = [head, "", "**Why the system raised this alert (most important first):**"]
    for i, r in enumerate(reasons, 1):
        typical = f"typical device: timing variation {r['typical']}" if r["feature"] == "beacon_cv" \
            else f"typical device: {r['typical']}"
        lines.append(f"{i}. The {r['plain']} was **{r['value']}** ({typical}). "
                     f"{r['why_it_matters']} *(+{r['contribution_pct_points']} points of confidence)*")
    if against:
        lines.append("")
        lines.append("**What argued against an attack:** " + "; ".join(FEATURE_PLAIN[a] for a in against)
                     + " looked normal, which the system weighed before deciding.")
    return {"summary": "\n".join(lines), "reasons": reasons, "counter_evidence": against}
