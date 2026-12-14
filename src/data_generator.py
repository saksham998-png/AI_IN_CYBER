"""Synthetic enterprise telemetry generator.

Produces *raw* logs (not features) for a simulated mid-sized enterprise, so that the
pipeline exercises real ingestion and feature engineering:

    data/raw/flows.csv     NetFlow/Zeek-style connection records
    data/raw/dns.csv       DNS resolver logs
    data/raw/auth.csv      Identity-provider (IdP / VPN) authentication logs
    data/raw/endpoint.csv  EDR events (file writes, renames, process launches)
    data/raw/users.csv     Identity baseline (home country, known devices)
    data/raw/windows.csv   Ground truth: one 15-min entity window per row with its label

Benign traffic includes ~15% "hard negatives" (backup jobs, IT admin scans, software
update heartbeats, travelling users, password typos, archive compression) so the
models face realistic false-positive pressure.
"""
import csv
import string

import numpy as np

from .config import (RAW_DIR, SEED, WINDOW_SECONDS, SIM_START_TS, SIM_DAYS, N_HOSTS, N_SERVERS,
                     N_BENIGN, N_PER_ATTACK, HARD_NEGATIVE_FRACTION, HOME_COUNTRY, CLASSES)

W = WINDOW_SECONDS
FOREIGN = ["US", "GB", "SG", "DE", "AE", "RU", "CN", "BR", "NG", "NL", "VN", "UA"]
BENIGN_DOMAINS = [
    "www.google.com", "outlook.office365.com", "login.microsoftonline.com", "teams.microsoft.com",
    "graph.microsoft.com", "www.linkedin.com", "github.com", "api.github.com", "slack.com",
    "zoom.us", "cdn.jsdelivr.net", "fonts.googleapis.com", "update.googleapis.com",
    "www.youtube.com", "drive.google.com", "accounts.google.com", "s3.amazonaws.com",
    "www.wikipedia.org", "news.ycombinator.com", "stackoverflow.com", "pypi.org",
    "registry.npmjs.org", "intranet.corp.local", "hr.corp.local", "sharepoint.corp.local",
    "erp.corp.local", "mail.corp.local", "vpn.corp.local", "www.bing.com", "edge.microsoft.com",
    "ocsp.digicert.com", "crl.globalsign.com", "time.windows.com", "www.salesforce.com",
    "app.hubspot.com", "www.dropbox.com", "web.whatsapp.com", "www.amazon.in",
    "www.irctc.co.in", "timesofindia.indiatimes.com",
]
DGA_TLDS = [".com", ".net", ".xyz", ".top", ".info", ".ru"]
B32 = "abcdefghijklmnopqrstuvwxyz234567"


class TelemetryGenerator:
    def __init__(self, seed: int = SEED):
        self.rng = np.random.default_rng(seed)
        r = self.rng
        self.hosts = [f"WS-{i:04d}" for i in range(1, N_HOSTS + 1)]
        self.host_ip = {h: f"10.10.{i // 250}.{i % 250 + 1}" for i, h in enumerate(self.hosts)}
        self.users = [f"user{i:04d}" for i in range(1, N_HOSTS + 1)]
        self.host_user = dict(zip(self.hosts, self.users))
        self.user_devices = {u: [f"DEV-{r.integers(1e6):06d}" for _ in range(r.integers(1, 3))]
                             for u in self.users}
        self.servers = [f"10.20.0.{i}" for i in range(1, N_SERVERS + 1)]
        self.backup_server = self.servers[0]
        firsts = [23, 31, 34, 35, 40, 45, 52, 54, 62, 77, 91, 104, 142, 151, 157, 185, 195, 203]
        self.ext_pool = [f"{r.choice(firsts)}.{r.integers(0, 256)}.{r.integers(0, 256)}.{r.integers(1, 255)}"
                         for _ in range(400)]
        p = 1.0 / np.arange(1, len(self.ext_pool) + 1) ** 1.1
        self.ext_p = p / p.sum()
        d = 1.0 / np.arange(1, len(BENIGN_DOMAINS) + 1) ** 1.0
        self.dom_p = d / d.sum()
        self.cloud_backup = self.ext_pool[5:8]
        self.flows, self.dns, self.auth, self.endpoint, self.windows = [], [], [], [], []
        self._wid = 0

    # ------------------------------------------------------------------ helpers
    def _ext_ip_new(self):
        r = self.rng
        return f"{r.choice([5, 37, 45, 80, 91, 141, 176, 185, 193, 194])}.{r.integers(0, 256)}." \
               f"{r.integers(0, 256)}.{r.integers(1, 255)}"

    def _start(self, offhours: bool) -> int:
        r = self.rng
        while True:
            day = int(r.integers(0, SIM_DAYS))
            weekend = (day % 7) in (5, 6)  # 2026-11-01 is a Sunday -> treat index 5/6 as weekend
            if offhours:
                hour = int(r.choice(list(range(0, 7)) + list(range(20, 24)))) if not weekend or r.random() < .5 \
                    else int(r.integers(0, 24))
            else:
                if weekend:
                    continue
                hour = int(r.integers(8, 20))
            minute = int(r.choice([0, 15, 30, 45]))
            return SIM_START_TS + day * 86400 + hour * 3600 + minute * 60

    def _new_window(self, label, scenario, offhours, host=None):
        self._wid += 1
        host = host or self.hosts[int(self.rng.integers(len(self.hosts)))]
        w = {"window_id": f"W{self._wid:06d}", "host": host, "user": self.host_user[host],
             "start_ts": self._start(offhours), "label": label, "scenario": scenario}
        self.windows.append(w)
        return w

    def _flow(self, w, ts, dst, port, bo, bi, dur, proto="tcp"):
        self.flows.append([w["window_id"], round(float(ts), 3), w["host"], w["user"], self.host_ip[w["host"]],
                           dst, int(port), proto, int(bo), int(bi), round(float(dur), 3)])

    def _dnsq(self, w, ts, q, qtype="A"):
        self.dns.append([w["window_id"], round(float(ts), 3), w["host"], q, qtype])

    def _auth(self, w, ts, attempted, src_ip, country, device, result):
        self.auth.append([w["window_id"], round(float(ts), 3), w["user"], attempted, src_ip, country, device, result])

    def _ep(self, w, ts, etype, entropy, detail):
        self.endpoint.append([w["window_id"], round(float(ts), 3), w["host"], etype, round(float(entropy), 3), detail])

    def _ts(self, w, n):
        return np.sort(self.rng.uniform(0, W, n)) + w["start_ts"]

    # ------------------------------------------------------------ benign layers
    def bg_flows(self, w, n_mean):
        r = self.rng
        n = int(r.poisson(n_mean)) + 1
        for t in self._ts(w, n):
            if r.random() < 0.3:
                dst = self.servers[int(r.integers(len(self.servers)))]
                port = r.choice([443, 445, 389, 88, 53, 135], p=[.35, .2, .15, .1, .1, .1])
            else:
                dst = self.ext_pool[int(r.choice(len(self.ext_pool), p=self.ext_p))]
                port = r.choice([443, 80, 8080, 993], p=[.82, .13, .02, .03])
            self._flow(w, t, dst, port, r.lognormal(6.8, 1.0), r.lognormal(8.8, 1.6), r.lognormal(0.3, 1.0))
        for t in self._ts(w, int(r.poisson(n * 0.5))):
            q = BENIGN_DOMAINS[int(r.choice(len(BENIGN_DOMAINS), p=self.dom_p))]
            self._dnsq(w, t, q, "AAAA" if r.random() < .2 else "A")
        return n

    def bg_auth(self, w, p=0.3):
        r = self.rng
        if r.random() < p:
            dev = self.user_devices[w["user"]][0]
            for t in self._ts(w, int(r.integers(1, 3))):
                self._auth(w, t, w["user"], self.host_ip[w["host"]], HOME_COUNTRY, dev, "success")

    def bg_endpoint(self, w, rate):
        r = self.rng
        for t in self._ts(w, int(r.poisson(rate))):
            hi = r.random() < 0.08
            self._ep(w, t, "file_write", r.uniform(7.5, 7.99) if hi else r.uniform(2.0, 6.0), "user_file")
        for t in self._ts(w, int(r.poisson(0.5))):
            self._ep(w, t, "file_rename", 0, "docx->docx")
        for t in self._ts(w, int(r.poisson(2))):
            self._ep(w, t, "process", 0, str(r.choice(["chrome.exe", "outlook.exe", "teams.exe", "excel.exe"])))

    def benign(self, scenario="normal"):
        r = self.rng
        off = r.random() < 0.2
        if scenario == "backup_job":
            off = True
        if scenario in ("it_admin_scan", "traveling_user", "new_device_enrolment"):
            off = False
        w = self._new_window("benign", scenario, off)
        self.bg_flows(w, 8 if off else 35)
        self.bg_auth(w)
        self.bg_endpoint(w, 3 if off else 15)

        if scenario == "backup_job":
            total = 10 ** r.uniform(7.3, 9.5)
            k = int(r.integers(2, 9))
            dst = self.backup_server if r.random() < .5 else self.cloud_backup[int(r.integers(3))]
            for t, frac in zip(self._ts(w, k), r.dirichlet(np.ones(k))):
                self._flow(w, t, dst, 443, total * frac, r.lognormal(8, 1), r.uniform(30, 400))
        elif scenario == "it_admin_scan":
            for _ in range(int(r.integers(10, 90))):
                dst = f"10.10.{r.integers(0, 2)}.{r.integers(1, 251)}"
                for t in self._ts(w, int(r.integers(1, 3))):
                    self._flow(w, t, dst, r.choice([445, 135, 22, 5985]), r.lognormal(7, .8), r.lognormal(7.5, .8), r.lognormal(-1, .5))
        elif scenario == "updater_heartbeat":
            dst = self.ext_pool[int(r.integers(10, 40))]
            iv = r.uniform(45, 300)
            t = w["start_ts"] + r.uniform(0, iv)
            while t < w["start_ts"] + W:
                self._flow(w, t, dst, 443, r.lognormal(6.0, .3), r.lognormal(6.5, .5), r.uniform(.05, .3))
                t += iv * (1 + r.normal(0, .03))
        elif scenario == "traveling_user":
            dev = self.user_devices[w["user"]][0]
            c = str(r.choice(FOREIGN[:5]))
            if r.random() < .3:
                self._auth(w, w["start_ts"] + 10, w["user"], self._ext_ip_new(), c, dev, "fail")
            self._auth(w, w["start_ts"] + 60, w["user"], self._ext_ip_new(), c, dev, "success")
        elif scenario == "new_device_enrolment":
            self._auth(w, w["start_ts"] + 30, w["user"], self.host_ip[w["host"]], HOME_COUNTRY,
                       f"DEV-NEW-{r.integers(1e6):06d}", "success")
        elif scenario == "forgot_password":
            dev = self.user_devices[w["user"]][0]
            ts = self._ts(w, int(r.integers(3, 11)))
            for t in ts[:-1]:
                self._auth(w, t, w["user"], self.host_ip[w["host"]], HOME_COUNTRY, dev, "fail")
            self._auth(w, ts[-1], w["user"], self.host_ip[w["host"]], HOME_COUNTRY, dev, "success")
        elif scenario == "archive_compress":
            for t in self._ts(w, int(r.integers(100, 600))):
                self._ep(w, t, "file_write", r.uniform(7.6, 7.99) if r.random() < r.uniform(.5, .9) else r.uniform(2, 6), "archive.zip")
            for t in self._ts(w, int(r.integers(0, 10))):
                self._ep(w, t, "file_rename", 0, "tmp->zip")

    # --------------------------------------------------------------- attacks
    def brute_force(self):
        r = self.rng
        w = self._new_window("brute_force", "password_spray" if r.random() < .5 else "credential_stuffing",
                             r.random() < .5)
        self.bg_flows(w, 3)
        attempts = int(r.integers(10, 300))
        if w["scenario"] == "password_spray":
            names = [self.users[int(i)] for i in r.integers(0, len(self.users), attempts)]
        else:
            pool = [f"{r.choice(['admin', 'svc', 'test', 'john', 'priya', 'info'])}{r.integers(1, 999)}" for _ in range(40)]
            names = [pool[int(i)] for i in r.integers(0, len(pool), attempts)]
        p_fail = r.uniform(0.92, 1.0)
        src = self._ext_ip_new()
        country = str(r.choice(FOREIGN))
        target = self.servers[int(r.integers(1, 5))]
        port = int(r.choice([3389, 22, 443]))
        for t, name in zip(self._ts(w, attempts), names):
            res = "fail" if r.random() < p_fail else "success"
            self._auth(w, t, name, src, country, f"DEV-UNK-{r.integers(1e4):04d}", res)
            self._flow(w, t, target, port, r.lognormal(6, .3), r.lognormal(6.3, .3), r.uniform(.05, .6))

    def account_takeover(self):
        r = self.rng
        w = self._new_window("account_takeover", "phishing_ato", r.random() < .6)
        self.bg_flows(w, 20)
        self.bg_endpoint(w, 8)
        known = self.user_devices[w["user"]][0]
        if r.random() < .5:  # victim's own login shortly before -> impossible travel
            self._auth(w, w["start_ts"] + r.uniform(0, 120), w["user"], self.host_ip[w["host"]], HOME_COUNTRY, known, "success")
        src = self._ext_ip_new()
        country = str(r.choice(FOREIGN))
        dev = f"DEV-NEW-{r.integers(1e6):06d}" if r.random() < .85 else known
        t = w["start_ts"] + r.uniform(150, 400)
        if r.random() < .6:  # MFA fatigue
            for _ in range(int(r.integers(2, 12))):
                self._auth(w, t, w["user"], src, country, dev, "mfa_denied")
                t += r.uniform(5, 30)
        for _ in range(int(r.integers(0, 3))):
            self._auth(w, t, w["user"], src, country, dev, "fail")
            t += r.uniform(5, 30)
        self._auth(w, t, w["user"], src, country, dev, "success")
        for tt in np.sort(r.uniform(t, w["start_ts"] + W, int(r.integers(3, 12)))):  # mailbox sync / file grab
            self._flow(w, tt, self.servers[int(r.integers(5, 10))], 443, r.lognormal(7, .5), r.lognormal(13, 1), r.uniform(1, 60))

    def c2_beacon(self):
        r = self.rng
        w = self._new_window("c2_beacon", "beacon", r.random() < .4)
        self.bg_flows(w, 15 if r.random() < .5 else 5)
        self.bg_auth(w)
        self.bg_endpoint(w, 8)
        c2 = self._ext_ip_new()
        iv = r.uniform(20, 300)
        jit = r.uniform(0, .15) if r.random() < .8 else r.uniform(.15, .35)
        port = int(r.choice([443, 8443, 8080, 80]))
        t = w["start_ts"] + r.uniform(0, iv)
        while t < w["start_ts"] + W:
            self._flow(w, t, c2, port, r.lognormal(5.8, .4), r.lognormal(6.2, .6), r.uniform(.05, .5))
            t += max(1.0, iv * (1 + r.normal(0, jit)))
        if r.random() < .35:  # DGA look-ups
            for tt in self._ts(w, int(r.integers(2, 15))):
                lbl = "".join(r.choice(list(string.ascii_lowercase + string.digits), int(r.integers(12, 22))))
                self._dnsq(w, tt, lbl + str(r.choice(DGA_TLDS)))
        else:
            self._dnsq(w, w["start_ts"] + 1, f"cdn-{r.choice(['sync', 'update', 'static'])}-{r.integers(10, 99)}.com")

    def data_exfiltration(self):
        r = self.rng
        variant = r.choice(["https_upload", "dns_tunnel", "low_and_slow"], p=[.5, .25, .25])
        w = self._new_window("data_exfiltration", str(variant), r.random() < .6)
        self.bg_flows(w, 12)
        self.bg_auth(w)
        self.bg_endpoint(w, 6)
        if variant == "dns_tunnel":
            dom = "".join(r.choice(list(string.ascii_lowercase), 7)) + ".com"
            resolver = self._ext_ip_new()
            for t in self._ts(w, int(r.integers(50, 400))):
                lbl = "".join(r.choice(list(B32), int(r.integers(40, 63))))
                self._dnsq(w, t, f"{lbl}.t.{dom}", "TXT" if r.random() < .8 else "A")
                self._flow(w, t, resolver, 53, r.lognormal(5.2, .2), r.lognormal(5, .3), .02, "udp")
        else:
            total = 10 ** (r.uniform(7.3, 9.3) if variant == "https_upload" else r.uniform(6.3, 7.1))
            dsts = [self._ext_ip_new() for _ in range(int(r.integers(1, 3)))]
            k = int(r.integers(1, 7)) if variant == "https_upload" else int(r.integers(5, 20))
            for t, frac in zip(self._ts(w, k), r.dirichlet(np.ones(k))):
                self._flow(w, t, dsts[int(r.integers(len(dsts)))], 443, total * frac, r.lognormal(8, .7), r.uniform(5, 300))

    def ransomware(self):
        r = self.rng
        w = self._new_window("ransomware", "encrypt_and_spread", r.random() < .7)
        self.bg_flows(w, 5)
        for _ in range(int(r.integers(8, 150))):
            dst = f"10.10.{r.integers(0, 2)}.{r.integers(1, 251)}"
            for t in self._ts(w, int(r.integers(1, 5))):
                self._flow(w, t, dst, 445, r.lognormal(9, 1), r.lognormal(7, 1), r.lognormal(0, .7))
        writes = int(r.integers(150, 1500))
        hi = r.uniform(.6, .98)
        for t in self._ts(w, writes):
            self._ep(w, t, "file_write", r.uniform(7.6, 7.99) if r.random() < hi else r.uniform(2, 6), "victim_file")
        for t in self._ts(w, int(writes * r.uniform(.3, 1.0))):
            self._ep(w, t, "file_rename", 0, f"docx->{r.choice(['locked', 'enc', 'crypt'])}")
        if r.random() < .7:
            self._ep(w, w["start_ts"] + r.uniform(0, 60), "process", 0,
                     str(r.choice(["vssadmin delete shadows /all /quiet", "wmic shadowcopy delete"])))

    # ------------------------------------------------------------------ driver
    def generate(self):
        r = self.rng
        hard = ["backup_job", "it_admin_scan", "updater_heartbeat", "traveling_user",
                "new_device_enrolment", "forgot_password", "archive_compress"]
        jobs = []
        n_hard = int(N_BENIGN * HARD_NEGATIVE_FRACTION)
        jobs += [("benign", hard[i % len(hard)]) for i in range(n_hard)]
        jobs += [("benign", "normal")] * (N_BENIGN - n_hard)
        for c in CLASSES[1:]:
            jobs += [(c, None)] * N_PER_ATTACK
        order = r.permutation(len(jobs))
        for i in order:
            label, scen = jobs[i]
            if label == "benign":
                self.benign(scen)
            else:
                getattr(self, label)()
        return self

    def write(self, out_dir=RAW_DIR):
        out_dir.mkdir(parents=True, exist_ok=True)
        specs = {
            "flows.csv": (["window_id", "ts", "src_host", "src_user", "src_ip", "dst_ip", "dst_port", "proto",
                           "bytes_out", "bytes_in", "duration"], self.flows),
            "dns.csv": (["window_id", "ts", "src_host", "query", "qtype"], self.dns),
            "auth.csv": (["window_id", "ts", "user", "username_attempted", "src_ip", "country", "device_id",
                          "result"], self.auth),
            "endpoint.csv": (["window_id", "ts", "host", "event_type", "entropy", "detail"], self.endpoint),
            "windows.csv": (["window_id", "host", "user", "start_ts", "label", "scenario"],
                            [[w[k] for k in ("window_id", "host", "user", "start_ts", "label", "scenario")]
                             for w in self.windows]),
            "users.csv": (["user", "home_country", "known_devices"],
                          [[u, HOME_COUNTRY, ";".join(d)] for u, d in self.user_devices.items()]),
        }
        counts = {}
        for name, (hdr, rows) in specs.items():
            with open(out_dir / name, "w", newline="", encoding="utf-8") as f:
                wr = csv.writer(f)
                wr.writerow(hdr)
                wr.writerows(rows)
            counts[name] = len(rows)
        return counts


def generate_raw(seed=SEED):
    return TelemetryGenerator(seed).generate().write()


if __name__ == "__main__":
    print(generate_raw())
