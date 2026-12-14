"""Feature engineering: turns raw per-window events into a 27-dimensional behavioural vector."""
import csv
import math
from collections import Counter

import numpy as np

from .config import FEATURES, LOG_FEATURES, CLASSES, WINDOW_SECONDS, PROC_DIR


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _is_internal(ip: str) -> bool:
    return ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.16.")


def _hour_offhours(ts: int) -> int:
    hour = (ts % 86400) // 3600
    day = (ts - 1793318400) // 86400
    weekend = (day % 7) in (5, 6)
    return int(weekend or hour < 7 or hour >= 20)


def window_features(win, users, flows, dns, auth, endpoint) -> dict:
    f = {}
    # ---------------- network
    f["n_flows"] = len(flows)
    dsts = [x["dst_ip"] for x in flows]
    f["uniq_dst_ips"] = len(set(dsts))
    f["uniq_dst_ports"] = len({x["dst_port"] for x in flows})
    bo = sum(x["bytes_out"] for x in flows)
    bi = sum(x["bytes_in"] for x in flows)
    f["bytes_out"] = bo
    f["bytes_in"] = bi
    f["out_in_ratio"] = bo / (bi + 1.0)
    f["ext_dst_ratio"] = (sum(not _is_internal(d) for d in dsts) / len(dsts)) if dsts else 0.0
    f["mean_duration"] = float(np.mean([x["duration"] for x in flows])) if flows else 0.0
    # periodicity: minimum coefficient of variation of inter-arrival times over destinations with >=4 flows
    by_dst = {}
    for x in flows:
        by_dst.setdefault(x["dst_ip"], []).append(x["ts"])
    cvs = []
    for ts in by_dst.values():
        if len(ts) >= 4:
            iat = np.diff(np.sort(ts))
            if iat.mean() > 0:
                cvs.append(iat.std() / iat.mean())
    f["beacon_cv"] = float(min(cvs)) if cvs else 1.0
    f["top_dst_share"] = (Counter(dsts).most_common(1)[0][1] / len(dsts)) if dsts else 0.0
    f["smb_fanout"] = len({x["dst_ip"] for x in flows if x["dst_port"] == 445 and x["dst_ip"].startswith("10.10.")})
    # ---------------- DNS
    f["dns_queries"] = len(dns)
    labels = [max(q["query"].split("."), key=len) for q in dns]
    f["dns_mean_entropy"] = float(np.mean([shannon_entropy(l) for l in labels])) if labels else 0.0
    f["dns_max_qlen"] = max((len(q["query"]) for q in dns), default=0)
    f["dns_txt_ratio"] = (sum(q["qtype"] == "TXT" for q in dns) / len(dns)) if dns else 0.0
    # ---------------- identity
    f["auth_attempts"] = len(auth)
    f["auth_fail_ratio"] = (sum(a["result"] != "success" for a in auth) / len(auth)) if auth else 0.0
    f["uniq_usernames"] = len({a["username_attempted"] for a in auth})
    f["mfa_denied"] = sum(a["result"] == "mfa_denied" for a in auth)
    base = users.get(win["user"], {"home": "IN", "devices": set()})
    succ = [a for a in auth if a["result"] == "success"]
    f["new_geo"] = int(any(a["country"] != base["home"] for a in succ))
    f["impossible_travel"] = int(len({a["country"] for a in auth if a["user"] == win["user"]
                                      and a["result"] in ("success", "mfa_denied")}) >= 2)
    f["new_device"] = int(any(a["device_id"] not in base["devices"] for a in succ))
    f["offhours"] = _hour_offhours(win["start_ts"])
    # ---------------- endpoint
    writes = [e for e in endpoint if e["event_type"] == "file_write"]
    f["file_write_rate"] = len(writes) / (WINDOW_SECONDS / 60)
    f["high_entropy_write_ratio"] = (sum(e["entropy"] >= 7.5 for e in writes) / len(writes)) if writes else 0.0
    f["ext_change_renames"] = sum(1 for e in endpoint if e["event_type"] == "file_rename"
                                  and e["detail"].split("->")[0] != e["detail"].split("->")[-1])
    f["shadow_copy_delete"] = int(any(e["event_type"] == "process" and "shadow" in e["detail"] for e in endpoint))
    return f


def build_feature_matrix(windows, users, grouped):
    X = np.zeros((len(windows), len(FEATURES)))
    y = np.zeros(len(windows), dtype=int)
    meta = []
    for i, w in enumerate(windows):
        wid = w["window_id"]
        f = window_features(w, users, grouped["flows.csv"].get(wid, []), grouped["dns.csv"].get(wid, []),
                            grouped["auth.csv"].get(wid, []), grouped["endpoint.csv"].get(wid, []))
        X[i] = [f[k] for k in FEATURES]
        y[i] = CLASSES.index(w["label"])
        meta.append({"window_id": wid, "host": w["host"], "user": w["user"], "start_ts": w["start_ts"],
                     "scenario": w["scenario"]})
    return X, y, meta


def save_features(X, y, meta, out_dir=PROC_DIR):
    out_dir.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out_dir / "features.npz", X=X, y=y)
    with open(out_dir / "features.csv", "w", newline="", encoding="utf-8") as f:
        wr = csv.writer(f)
        wr.writerow(["window_id", "host_token", "user_token", "start_ts", "scenario"] + FEATURES + ["label"])
        for m, row, lab in zip(meta, X, y):
            wr.writerow([m["window_id"], m["host"], m["user"], m["start_ts"], m["scenario"]]
                        + [round(v, 5) for v in row] + [CLASSES[lab]])


class AnomalyTransform:
    """log1p on heavy-tailed features, then z-score using benign training statistics."""

    def __init__(self):
        self.log_idx = [FEATURES.index(f) for f in LOG_FEATURES]

    def _log(self, X):
        Z = np.array(X, dtype=float, copy=True)
        Z[:, self.log_idx] = np.log1p(np.maximum(Z[:, self.log_idx], 0))
        return Z

    def fit(self, X):
        Z = self._log(X)
        self.mu = Z.mean(0)
        self.sd = Z.std(0) + 1e-6
        return self

    def transform(self, X):
        return np.clip((self._log(X) - self.mu) / self.sd, -15, 15)
