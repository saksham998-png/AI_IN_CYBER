"""Central configuration for the AI Threat Detection & Prevention System (AI-TDPS)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
PROC_DIR = DATA_DIR / "processed"
OUT_DIR = ROOT / "outputs"
FIG_DIR = OUT_DIR / "figures"
REPORT_DIR = ROOT / "report"

SEED = 42
WINDOW_SECONDS = 900            # 15-minute behavioural windows per host/user entity
SIM_START_TS = 1793318400       # 2026-11-01 00:00:00 UTC (simulated period start)
SIM_DAYS = 14

N_HOSTS = 250
N_SERVERS = 30
N_BENIGN = 5000
N_PER_ATTACK = 350
HARD_NEGATIVE_FRACTION = 0.15   # share of benign windows that *look* suspicious
HOME_COUNTRY = "IN"

CLASSES = ["benign", "brute_force", "account_takeover", "c2_beacon",
           "data_exfiltration", "ransomware"]
CLASS_DISPLAY = {
    "benign": "Benign",
    "brute_force": "Brute force / credential stuffing",
    "account_takeover": "Phishing-led account takeover",
    "c2_beacon": "Malware C2 beaconing",
    "data_exfiltration": "Data exfiltration",
    "ransomware": "Ransomware",
}
MITRE = {
    "brute_force": ["T1110 Brute Force", "T1110.003 Password Spraying", "T1110.004 Credential Stuffing"],
    "account_takeover": ["T1566 Phishing", "T1078 Valid Accounts", "T1621 MFA Request Generation"],
    "c2_beacon": ["T1071.001 Web Protocols", "T1573 Encrypted Channel", "T1568.002 Domain Generation Algorithms"],
    "data_exfiltration": ["T1041 Exfiltration Over C2 Channel", "T1567 Exfiltration Over Web Service",
                          "T1048.003 Exfiltration Over Unencrypted Protocol (DNS)"],
    "ransomware": ["T1486 Data Encrypted for Impact", "T1490 Inhibit System Recovery",
                   "T1021.002 SMB/Windows Admin Shares"],
}

FEATURES = [
    # network flow behaviour
    "n_flows", "uniq_dst_ips", "uniq_dst_ports", "bytes_out", "bytes_in", "out_in_ratio",
    "ext_dst_ratio", "mean_duration", "beacon_cv", "top_dst_share", "smb_fanout",
    # DNS behaviour
    "dns_queries", "dns_mean_entropy", "dns_max_qlen", "dns_txt_ratio",
    # identity / authentication behaviour
    "auth_attempts", "auth_fail_ratio", "uniq_usernames", "mfa_denied", "new_geo",
    "impossible_travel", "new_device", "offhours",
    # endpoint behaviour
    "file_write_rate", "high_entropy_write_ratio", "ext_change_renames", "shadow_copy_delete",
]
# heavy-tailed features that are log1p-transformed for the distance/reconstruction based models
LOG_FEATURES = ["n_flows", "uniq_dst_ips", "uniq_dst_ports", "bytes_out", "bytes_in", "out_in_ratio",
                "mean_duration", "smb_fanout", "dns_queries", "dns_max_qlen", "auth_attempts",
                "uniq_usernames", "mfa_denied", "file_write_rate", "ext_change_renames"]

# Plain-language names used by the XAI layer for non-technical audiences
FEATURE_PLAIN = {
    "n_flows": "number of network connections",
    "uniq_dst_ips": "number of different servers contacted",
    "uniq_dst_ports": "number of different network services used",
    "bytes_out": "amount of data sent out",
    "bytes_in": "amount of data received",
    "out_in_ratio": "ratio of data sent vs. received",
    "ext_dst_ratio": "share of traffic going to the internet",
    "mean_duration": "average connection length",
    "beacon_cv": "regularity of repeated connections (lower = more machine-like)",
    "top_dst_share": "share of traffic going to a single server",
    "smb_fanout": "number of internal machines reached over file-sharing",
    "dns_queries": "number of website look-ups (DNS)",
    "dns_mean_entropy": "randomness of website names looked up",
    "dns_max_qlen": "longest website name looked up",
    "dns_txt_ratio": "share of unusual TXT-type DNS look-ups",
    "auth_attempts": "number of login attempts",
    "auth_fail_ratio": "share of failed logins",
    "uniq_usernames": "number of different usernames tried",
    "mfa_denied": "number of rejected MFA push prompts",
    "new_geo": "login from an unusual country",
    "impossible_travel": "logins from two countries within minutes",
    "new_device": "login from a never-seen device",
    "offhours": "activity outside business hours",
    "file_write_rate": "files written per minute",
    "high_entropy_write_ratio": "share of files that look encrypted",
    "ext_change_renames": "files renamed to a new extension",
    "shadow_copy_delete": "attempt to delete backup snapshots",
}

# Features an attacker can cheaply manipulate in the C2/exfiltration evasion experiment.
# (feature, direction, min_fraction_of_original) - direction: "any", "up", "down".
ATTACKER_CONTROLLABLE = {
    "n_flows": ("up", None),            # add decoy / padding connections
    "uniq_dst_ips": ("up", None),       # talk to extra benign destinations
    "uniq_dst_ports": ("any", None),
    "bytes_out": ("down", 0.10),        # low-and-slow: at most 10x slower exfil
    "bytes_in": ("up", None),           # pad with downloads
    "out_in_ratio": ("down", 0.05),
    "ext_dst_ratio": ("any", None),
    "mean_duration": ("any", None),
    "beacon_cv": ("up", None),          # add jitter to the beacon
    "top_dst_share": ("down", 0.20),    # spread traffic over more endpoints
    "dns_queries": ("any", None),
    "dns_mean_entropy": ("down", 0.60), # dictionary-word DGA
    "dns_max_qlen": ("down", 0.50),
    "dns_txt_ratio": ("down", 0.30),
    "offhours": ("any", None),          # operate during business hours
}

SEVERITY_BANDS = [(85, "CRITICAL"), (70, "HIGH"), (50, "MEDIUM"), (35, "LOW")]
