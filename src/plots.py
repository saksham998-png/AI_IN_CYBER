"""Figures for the report (matplotlib, static PNG)."""
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402
import numpy as np  # noqa: E402

TEXT, TEXT2, GRID, SURF = "#191919", "#666666", "#e6e6e6", "#ffffff"
BLUE, ORANGE, AQUA, YELLOW, MAGENTA, GREEN, VIOLET, RED = \
    "#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "text.color": TEXT, "axes.labelcolor": TEXT2,
    "axes.edgecolor": GRID, "xtick.color": TEXT2, "ytick.color": TEXT2, "axes.spines.top": False,
    "axes.spines.right": False, "figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.dpi": 160,
    "axes.titleweight": "bold", "axes.titlesize": 12, "axes.titlelocation": "left",
})


def _save(fig, path):
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def architecture(path):
    fig, ax = plt.subplots(figsize=(13, 5.0))
    ax.set_xlim(0, 13); ax.set_ylim(0, 5.0); ax.axis("off")

    def box(x, y, w, h, title, lines, color):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.12",
                                    fc=color + "1f", ec=color, lw=1.5))
        ax.text(x + w / 2, y + h - 0.22, title, ha="center", va="top", fontsize=10.5, weight="bold", color=TEXT)
        ax.text(x + w / 2, y + h - 0.58, "\n".join(lines), ha="center", va="top", fontsize=8.3, color=TEXT2,
                linespacing=1.35)

    def arrow(x1, y1, x2, y2):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="-|>", color=TEXT2, lw=1.4, mutation_scale=14))

    box(0.1, 2.75, 2.2, 2.2, "1. Data sources", ["Firewall / NetFlow (Zeek)", "DNS resolver logs",
                                              "IdP / VPN auth logs", "EDR endpoint events",
                                              "Identity baseline (HR/AD)", "Threat-intel feeds"], BLUE)
    box(2.75, 2.75, 2.3, 2.2, "2. Ingestion", ["Fluent Bit / Kafka topics", "Schema validation",
                                            "HMAC pseudonymisation", "of users & hosts",
                                            "Time-sync + dedup", "Raw lake (90-day TTL)"], AQUA)
    box(5.5, 2.75, 2.3, 2.2, "3. Feature engineering", ["15-min entity windows", "27 behavioural features:",
                                                       "network, DNS, identity,", "endpoint",
                                                       "Feature store (online", "+ offline)"], VIOLET)
    box(8.25, 2.75, 2.3, 2.2, "4. Detection models", ["Random Forest classifier", "(known attacks, 6 classes)",
                                                     "Isolation Forest", "Deep autoencoder",
                                                     "(zero-day anomalies)", "Hardened: adv. training"], ORANGE)
    box(10.95, 2.75, 1.95, 2.2, "5. Risk fusion", ["0.75 x P(attack)", "+ 0.25 x anomaly pct.",
                                                  "Severity bands", "MITRE ATT&CK map", "Alert dedup"], RED)
    box(8.25, 0.05, 4.65, 1.95, "6. Alerting, XAI & response", ["SIEM / SOC console alert with Shapley explanation",
                                                               "Plain-English summary for managers",
                                                               "SOAR playbooks: AUTO (low-impact) vs",
                                                               "PENDING APPROVAL (disruptive actions)",
                                                               "Isolate host, block IoC, revoke sessions"], GREEN)
    box(0.1, 0.05, 7.7, 1.95, "7. Feedback, MLOps & governance", ["Analyst verdicts (TP/FP) -> labelled store -> weekly retraining",
                                                                "Drift monitoring (PSI) & champion/challenger model registry",
                                                                "Adversarial red-team tests before every release",
                                                                "Data-protection impact assessment, access audit, retention limits"], YELLOW)
    for x1, x2 in ((2.3, 2.75), (5.05, 5.5), (7.8, 8.25), (10.55, 10.95)):
        arrow(x1, 3.85, x2, 3.85)
    arrow(11.9, 2.75, 11.9, 2.0)
    arrow(8.25, 1.0, 7.8, 1.0)
    arrow(4.0, 2.0, 6.65, 2.75)
    ax.text(5.5, 2.25, "retrain", fontsize=8, color=TEXT2, rotation=0)
    ax.set_title("AI-TDPS end-to-end pipeline", loc="left", pad=4)
    _save(fig, path)


def confusion_matrix(M, labels, path, title):
    Mn = M / np.maximum(M.sum(1, keepdims=True), 1)
    fig, ax = plt.subplots(figsize=(7.4, 6.2))
    ax.imshow(Mn, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(labels))); ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=35, ha="right"); ax.set_yticklabels(labels)
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, f"{M[i, j]}", ha="center", va="center", fontsize=9,
                    color="white" if Mn[i, j] > 0.55 else TEXT)
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
    ax.set_title(title)
    for s in ax.spines.values():
        s.set_visible(False)
    _save(fig, path)


def hbar(values, labels, path, title, xlabel, color=BLUE, top=15, fmt="{:.3f}"):
    o = np.argsort(values)[::-1][:top][::-1]
    fig, ax = plt.subplots(figsize=(8, 0.36 * len(o) + 1.2))
    ax.barh(range(len(o)), np.asarray(values)[o], color=color, height=0.62)
    ax.set_yticks(range(len(o))); ax.set_yticklabels([labels[i] for i in o])
    for k, i in enumerate(o):
        ax.text(values[i], k, " " + fmt.format(values[i]), va="center", fontsize=8.5, color=TEXT)
    ax.set_xlabel(xlabel); ax.set_title(title)
    ax.grid(axis="x", color=GRID, lw=0.8); ax.set_axisbelow(True)
    _save(fig, path)


def score_hist(score_benign, score_mal, thr, path, title, xlabel):
    fig, ax = plt.subplots(figsize=(8, 4))
    bins = np.linspace(min(score_benign.min(), score_mal.min()), max(score_benign.max(), score_mal.max()), 50)
    ax.hist(score_benign, bins=bins, color=BLUE, alpha=0.75, label="Benign windows", density=True, edgecolor=SURF, lw=0.6)
    ax.hist(score_mal, bins=bins, color=ORANGE, alpha=0.75, label="Attack windows", density=True, edgecolor=SURF, lw=0.6)
    ax.axvline(thr, color=TEXT, ls="--", lw=1.2)
    ax.text(thr, ax.get_ylim()[1] * 0.92, "  alert threshold\n  (99th pct. benign)", fontsize=8.5, color=TEXT)
    ax.set_xlabel(xlabel); ax.set_ylabel("Density"); ax.set_title(title)
    ax.legend(frameon=False)
    _save(fig, path)


def shap_bars(phi, labels, values, base, fx, path, title, top=8):
    o = np.argsort(np.abs(phi))[::-1][:top][::-1]
    fig, ax = plt.subplots(figsize=(9, 0.5 * len(o) + 1.6))
    cols = [ORANGE if phi[i] > 0 else BLUE for i in o]
    ax.barh(range(len(o)), phi[o] * 100, color=cols, height=0.62)
    ax.set_yticks(range(len(o)))
    ax.set_yticklabels([f"{labels[i]} = {values[i]}" for i in o], fontsize=9)
    for k, i in enumerate(o):
        ax.text(phi[i] * 100, k, f" {phi[i] * 100:+.1f}" if phi[i] > 0 else f"{phi[i] * 100:+.1f} ",
                va="center", ha="left" if phi[i] > 0 else "right", fontsize=8.5, color=TEXT)
    ax.axvline(0, color=TEXT2, lw=0.8)
    ax.set_xlabel("Contribution to attack confidence (percentage points)")
    ax.set_title(title)
    ax.text(0.0, -0.22 if len(o) > 5 else -0.32,
            f"Baseline (average device): {base * 100:.1f}%   ->   this device: {fx * 100:.1f}%     "
            "orange = pushes toward attack, blue = pushes toward benign",
            transform=ax.transAxes, fontsize=8.5, color=TEXT2)
    ax.grid(axis="x", color=GRID, lw=0.8); ax.set_axisbelow(True)
    _save(fig, path)


def bars(values, labels, path, title, ylabel, colors=None, pct=True):
    fig, ax = plt.subplots(figsize=(8.4, 4.2))
    colors = colors or [BLUE] * len(values)
    x = np.arange(len(values))
    ax.bar(x, np.asarray(values) * (100 if pct else 1), color=colors, width=0.6)
    for i, v in enumerate(values):
        ax.text(i, v * (100 if pct else 1), f"{v * 100:.1f}%" if pct else f"{v:.3f}", ha="center", va="bottom",
                fontsize=9.5, color=TEXT)
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=9)
    ax.set_ylabel(ylabel); ax.set_title(title)
    if pct:
        ax.set_ylim(0, 108)
    ax.grid(axis="y", color=GRID, lw=0.8); ax.set_axisbelow(True)
    _save(fig, path)
