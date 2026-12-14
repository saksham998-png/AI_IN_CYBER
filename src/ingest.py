"""Data ingestion layer: schema validation, privacy-preserving pseudonymisation, windowing.

In production this stage would sit behind Kafka / Fluent Bit collectors; here it reads the
raw CSV logs. Identities (usernames, hostnames) are replaced with keyed HMAC-SHA256 tokens
*before* anything reaches the feature store, so analysts and models never see raw identities.
Re-identification is only possible for whoever holds the key (e.g. the IR lead via a vault).
"""
import csv
import hashlib
import hmac
import os
from collections import defaultdict

from .config import RAW_DIR

SCHEMAS = {
    "flows.csv": ["window_id", "ts", "src_host", "src_user", "src_ip", "dst_ip", "dst_port", "proto",
                  "bytes_out", "bytes_in", "duration"],
    "dns.csv": ["window_id", "ts", "src_host", "query", "qtype"],
    "auth.csv": ["window_id", "ts", "user", "username_attempted", "src_ip", "country", "device_id", "result"],
    "endpoint.csv": ["window_id", "ts", "host", "event_type", "entropy", "detail"],
    "windows.csv": ["window_id", "host", "user", "start_ts", "label", "scenario"],
    "users.csv": ["user", "home_country", "known_devices"],
}
PII_FIELDS = {"src_host", "src_user", "user", "username_attempted", "host"}
NUMERIC = {"ts": float, "dst_port": int, "bytes_out": int, "bytes_in": int, "duration": float,
           "entropy": float, "start_ts": int}


class Pseudonymiser:
    def __init__(self, key: str | None = None):
        key = key or os.environ.get("AITDP_PSEUDO_KEY")
        self.demo_key = key is None
        self.key = (key or "demo-key-change-me-in-production").encode()
        self._cache = {}

    def __call__(self, value: str, prefix: str = "id") -> str:
        if value not in self._cache:
            self._cache[value] = f"{prefix}_" + hmac.new(self.key, value.encode(), hashlib.sha256).hexdigest()[:12]
        return self._cache[value]


def _read(name, pseudo, stats, raw_dir):
    path = raw_dir / name
    rows, bad = [], 0
    with open(path, newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        missing = set(SCHEMAS[name]) - set(rd.fieldnames or [])
        if missing:
            raise ValueError(f"{name}: schema violation, missing columns {missing}")
        for row in rd:
            try:
                for k, cast in NUMERIC.items():
                    if k in row:
                        row[k] = cast(row[k])
            except (TypeError, ValueError):
                bad += 1
                continue
            for k in PII_FIELDS & row.keys():
                if name == "auth.csv" and k == "username_attempted":
                    row[k] = pseudo(row[k], "u")
                else:
                    row[k] = pseudo(row[k], "h" if "host" in k else "u")
            rows.append(row)
    stats[name] = {"rows": len(rows), "rejected": bad}
    return rows


def ingest(raw_dir=RAW_DIR, key=None):
    """Return pseudonymised events grouped per window plus ingestion statistics."""
    pseudo = Pseudonymiser(key)
    stats = {}
    windows = _read("windows.csv", pseudo, stats, raw_dir)
    users = {}
    for u in _read("users.csv", pseudo, stats, raw_dir):
        users[u["user"]] = {"home": u["home_country"], "devices": set(u["known_devices"].split(";"))}
    grouped = {name: defaultdict(list) for name in ("flows.csv", "dns.csv", "auth.csv", "endpoint.csv")}
    for name in grouped:
        for row in _read(name, pseudo, stats, raw_dir):
            grouped[name][row["window_id"]].append(row)
    stats["pseudonymisation"] = "HMAC-SHA256 (demo key - set AITDP_PSEUDO_KEY)" if pseudo.demo_key \
        else "HMAC-SHA256 (key from AITDP_PSEUDO_KEY)"
    return windows, users, grouped, stats
