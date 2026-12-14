"""AI-TDPS - end-to-end pipeline runner.

    python run_all.py            # generate data (if missing) and run every experiment
    python run_all.py --regen    # force regeneration of raw telemetry

Outputs land in outputs/ (metrics.json, alerts.json, figures/, xai_alert_explanation.md).
"""
import argparse
import json
import time

import numpy as np

from src import plots
from src.adversarial import evasion_attack, adversarial_training, label_flip_poisoning
from src.alerting import risk_score, severity, build_alert
from src.config import (RAW_DIR, OUT_DIR, FIG_DIR, SEED, CLASSES, CLASS_DISPLAY, FEATURES, FEATURE_PLAIN)
from src.data_generator import generate_raw
from src.features import build_feature_matrix, save_features, AnomalyTransform
from src.ingest import ingest
from src.metrics import confusion, per_class, roc_auc, average_precision, binary_at_threshold
from src.models import RandomForest, IsolationForest, Autoencoder
from src.xai import shapley_values, permutation_importance, narrate, _fmt

ALERT_THRESHOLD = 50.0  # MEDIUM and above become SOC alerts; LOW is logged for threat hunting


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def stratified_split(y, rng, fracs=(0.6, 0.2, 0.2)):
    tr, va, te = [], [], []
    for c in np.unique(y):
        idx = rng.permutation(np.flatnonzero(y == c))
        a, b = int(len(idx) * fracs[0]), int(len(idx) * (fracs[0] + fracs[1]))
        tr += list(idx[:a]); va += list(idx[a:b]); te += list(idx[b:])
    return np.array(tr), np.array(va), np.array(te)


def macro_f1(y, p):
    return float(np.mean([v["f1"] for v in per_class(confusion(y, p, len(CLASSES)), CLASSES).values()]))


def make_rf(seed=SEED):
    return lambda: RandomForest(n_estimators=80, max_depth=14, min_samples_leaf=2, random_state=seed)


def main(regen=False):
    rng = np.random.default_rng(SEED)
    OUT_DIR.mkdir(exist_ok=True); FIG_DIR.mkdir(parents=True, exist_ok=True)
    R = {}

    # ------------------------------------------------------------------ 1. data
    if regen or not (RAW_DIR / "windows.csv").exists():
        log("Generating synthetic enterprise telemetry ...")
        R["raw_counts"] = generate_raw()
    log("Ingesting + pseudonymising raw logs ...")
    windows, users, grouped, ing_stats = ingest()
    R["ingestion"] = ing_stats
    log("Engineering features ...")
    X, y, meta = build_feature_matrix(windows, users, grouped)
    save_features(X, y, meta)
    R["dataset"] = {"windows": int(len(y)), "features": len(FEATURES),
                    "class_counts": {CLASSES[i]: int((y == i).sum()) for i in range(len(CLASSES))},
                    "hard_negative_windows": int(sum(m["scenario"] != "normal" for m, l in zip(meta, y) if l == 0))}
    tr, va, te = stratified_split(y, rng)
    Xtr, ytr, Xva, yva, Xte, yte = X[tr], y[tr], X[va], y[va], X[te], y[te]
    meta_te = [meta[i] for i in te]
    R["split"] = {"train": len(tr), "validation": len(va), "test": len(te)}

    # ------------------------------------------------------- 2. supervised model
    log("Training Random Forest (80 trees) ...")
    t0 = time.time()
    rf = make_rf()().fit(Xtr, ytr, n_classes=len(CLASSES))
    R["rf_train_seconds"] = round(time.time() - t0, 1)
    P = rf.predict_proba(Xte)
    pred = P.argmax(1)
    M = confusion(yte, pred, len(CLASSES))
    pc = per_class(M, CLASSES)
    R["rf"] = {"per_class": pc, "macro_f1": float(np.mean([v["f1"] for v in pc.values()])),
               "accuracy": float((pred == yte).mean()), "confusion": M.tolist(),
               "binary_auc": roc_auc(yte != 0, 1 - P[:, 0]),
               "binary_ap": average_precision(yte != 0, 1 - P[:, 0]),
               "binary_at_0.5": binary_at_threshold(yte != 0, 1 - P[:, 0], 0.5)}
    short = ["Benign", "Brute force", "Acct takeover", "C2 beacon", "Exfiltration", "Ransomware"]
    plots.confusion_matrix(M, short, FIG_DIR / "confusion_matrix.png", "Random Forest - test-set confusion matrix")

    log("Permutation importance (global XAI) ...")
    imp, _ = permutation_importance(rf.predict, Xva, yva, macro_f1, n_repeats=3)
    R["permutation_importance"] = {FEATURES[i]: round(float(imp[i]), 4) for i in np.argsort(-imp)}
    plots.hbar(imp, FEATURES, FIG_DIR / "feature_importance.png",
               "Global feature importance (permutation, validation set)", "Drop in macro-F1 when feature is shuffled")

    # ------------------------------------------------------ 3. anomaly models
    log("Training Isolation Forest + Autoencoder on benign behaviour ...")
    tf = AnomalyTransform().fit(Xtr[ytr == 0])
    Ztr_b, Zva, Zte = tf.transform(Xtr[ytr == 0]), tf.transform(Xva), tf.transform(Xte)
    iso = IsolationForest(n_estimators=200, random_state=SEED).fit(Ztr_b)
    ae = Autoencoder(layers=(16, 6, 16), epochs=80, random_state=SEED).fit(Ztr_b)
    ref_if = np.sort(iso.score_samples(Zva[yva == 0]))
    ref_ae = np.sort(ae.score_samples(Zva[yva == 0]))
    s_if, s_ae = iso.score_samples(Zte), ae.score_samples(Zte)

    def anomaly_pct(Z):
        a = np.searchsorted(ref_if, iso.score_samples(Z), side="right") / len(ref_if)
        b = np.searchsorted(ref_ae, ae.score_samples(Z), side="right") / len(ref_ae)
        return np.maximum(a, b)

    thr_if, thr_ae = np.quantile(ref_if, 0.99), np.quantile(ref_ae, 0.99)
    R["anomaly"] = {}
    for name, s, thr in (("isolation_forest", s_if, thr_if), ("autoencoder", s_ae, thr_ae)):
        R["anomaly"][name] = {"auc": roc_auc(yte != 0, s), "ap": average_precision(yte != 0, s),
                              "at_99pct_benign": binary_at_threshold(yte != 0, s, thr),
                              "per_class_detection": {CLASSES[c]: float((s[yte == c] >= thr).mean())
                                                      for c in range(1, len(CLASSES))}}
    R["anomaly"]["autoencoder"]["final_train_mse"] = float(ae.loss_curve[-1])
    plots.score_hist(s_if[yte == 0], s_if[yte != 0], thr_if, FIG_DIR / "anomaly_scores.png",
                     "Isolation Forest anomaly scores (test set)", "Anomaly score (higher = more unusual)")

    # ------------------------------------------- 4. hybrid risk fusion & alerts
    log("Risk fusion and alert generation ...")
    a_te = anomaly_pct(Zte)
    risk = risk_score(P[:, 0], a_te)
    R["hybrid"] = {"auc": roc_auc(yte != 0, risk), "ap": average_precision(yte != 0, risk),
                   "at_alert_threshold": binary_at_threshold(yte != 0, risk, ALERT_THRESHOLD),
                   "per_class_detection": {CLASSES[c]: float((risk[yte == c] >= ALERT_THRESHOLD).mean())
                                           for c in range(1, len(CLASSES))}}
    sev = [severity(r) for r in risk]
    R["hybrid"]["severity_counts"] = {s: int(sum(v == s for v in sev)) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    hard_mask = np.array([m["scenario"] != "normal" for m in meta_te]) & (yte == 0)
    R["hybrid"]["hard_negative_fpr"] = float((risk[hard_mask] >= ALERT_THRESHOLD).mean())
    R["hybrid"]["normal_benign_fpr"] = float((risk[(~hard_mask) & (yte == 0)] >= ALERT_THRESHOLD).mean())
    fp_by_scen = {}
    for m, r_, l in zip(meta_te, risk, yte):
        if l == 0 and m["scenario"] != "normal":
            fp_by_scen.setdefault(m["scenario"], []).append(r_ >= ALERT_THRESHOLD)
    R["hybrid"]["fpr_by_hard_negative"] = {k: float(np.mean(v)) for k, v in fp_by_scen.items()}

    # ---------------------------------------------------------- 5. zero-day test
    log("Zero-day simulation (ransomware withheld from training) ...")
    rid = CLASSES.index("ransomware")
    keep = ytr != rid
    rf_nr = make_rf()().fit(Xtr[keep], ytr[keep], n_classes=len(CLASSES))
    P_nr = rf_nr.predict_proba(Xte)
    rmask = yte == rid
    risk_nr = risk_score(P_nr[:, 0], a_te)
    R["zero_day"] = {
        "rf_only_detects": float((P_nr[rmask].argmax(1) != 0).mean()),
        "isolation_forest_detects": float((s_if[rmask] >= thr_if).mean()),
        "autoencoder_detects": float((s_ae[rmask] >= thr_ae).mean()),
        "hybrid_detects": float((risk_nr[rmask] >= ALERT_THRESHOLD).mean()),
        "rf_only_predicted_as": {CLASSES[c]: int((P_nr[rmask].argmax(1) == c).sum()) for c in range(len(CLASSES))},
    }
    z = R["zero_day"]
    plots.bars([z["rf_only_detects"], z["isolation_forest_detects"], z["autoencoder_detects"], z["hybrid_detects"]],
               ["RF only\n(never saw ransomware)", "Isolation Forest", "Autoencoder", "Hybrid risk fusion"],
               FIG_DIR / "zero_day.png", "Detecting an unseen attack family (ransomware withheld from training)",
               "Ransomware windows detected (%)", colors=[plots.BLUE] * 4)

    # ------------------------------------------------------------------ 6. XAI
    log("Explaining alerts with Shapley values ...")
    bg = Xtr[ytr == 0][rng.choice((ytr == 0).sum(), 100, replace=False)]
    alerts = []
    order = np.argsort(-risk)
    explained_per_class = {}
    showcase = None
    c2 = CLASSES.index("c2_beacon")
    cand = [i for i in range(len(yte)) if yte[i] == c2 and pred[i] == c2 and 0.75 <= P[i, c2] <= 0.97]
    showcase_idx = cand[int(np.argmin([abs(P[i, c2] - 0.9) for i in cand]))] if cand else \
        int(np.flatnonzero((yte == c2) & (pred == c2))[0])
    for i in order:
        if risk[i] < ALERT_THRESHOLD:
            break
        k = int(pred[i])
        key = CLASSES[k]
        explanation = None
        if explained_per_class.get(key, 0) < 6 or i == showcase_idx:
            target = k if k != 0 else int(np.argmax(P[i, 1:]) + 1)
            phi, base = shapley_values(lambda Z: rf.predict_proba(Z)[:, target], Xte[i], bg, n_perm=120,
                                       rng=np.random.default_rng(int(i)))
            explanation = narrate(Xte[i], phi, CLASSES[target], P[i, target], meta_te[i]["host"], bg,
                                  risk=risk[i], severity=sev[i])
            explanation["shapley_check"] = {"base_value": round(base, 4), "sum_phi": round(float(phi.sum()), 4),
                                            "model_output": round(float(P[i, target]), 4)}
            explained_per_class[key] = explained_per_class.get(key, 0) + 1
            if i == showcase_idx:
                showcase = (i, phi, base, target)
        alerts.append(build_alert(meta_te[i], k, P[i], risk[i], sev[i], explanation))
    if showcase is None:
        i = showcase_idx
        phi, base = shapley_values(lambda Z: rf.predict_proba(Z)[:, c2], Xte[i], bg, n_perm=120)
        showcase = (i, phi, base, c2)
    i, phi, base, target = showcase
    exp = narrate(Xte[i], phi, CLASSES[target], P[i, target], meta_te[i]["host"], bg, top_k=4,
                  risk=risk[i], severity=sev[i])
    vals = [_fmt(f, Xte[i][j]) for j, f in enumerate(FEATURES)]
    plain_short = {f: FEATURE_PLAIN[f].split(" (")[0].capitalize() for f in FEATURES}
    plots.shap_bars(phi, [plain_short[f] for f in FEATURES], vals, base, P[i, target],
                    FIG_DIR / "xai_alert_explanation.png",
                    f"Why alert AL-{meta_te[i]['window_id']} was raised ({CLASS_DISPLAY[CLASSES[target]]})")
    R["xai_showcase"] = {"alert_id": f"AL-{meta_te[i]['window_id']}", "host": meta_te[i]["host"],
                         "class": CLASSES[target], "confidence": float(P[i, target]),
                         "risk": float(risk[i]), "severity": sev[i], "base_value": base,
                         "sum_phi": float(phi.sum()), "reasons": exp["reasons"],
                         "counter_evidence": exp["counter_evidence"], "summary": exp["summary"],
                         "top_shapley": {FEATURES[j]: round(float(phi[j]), 4) for j in np.argsort(-np.abs(phi))[:8]}}
    sc_alert = next(a for a in alerts if a["alert_id"] == R["xai_showcase"]["alert_id"])
    R["xai_showcase"]["actions"] = sc_alert["response_actions"]
    with open(OUT_DIR / "xai_alert_explanation.md", "w", encoding="utf-8") as f:
        f.write(f"# Alert explanation for non-technical stakeholders\n\n{exp['summary']}\n\n"
                "**What happens next:**\n\n" +
                "\n".join(f"- {x['action']} - "
                          f"{'done automatically' if x['mode'] == 'AUTO' else 'waiting for an analyst to approve'}"
                          for x in sc_alert["response_actions"]) + "\n")
    with open(OUT_DIR / "alerts.json", "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)
    R["alerts_generated"] = len(alerts)
    R["alerts_explained"] = int(sum(a["explanation"] is not None for a in alerts))
    R["auto_vs_approval"] = {
        "AUTO": int(sum(x["mode"] == "AUTO" for a in alerts for x in a["response_actions"])),
        "PENDING_ANALYST_APPROVAL": int(sum(x["mode"] != "AUTO" for a in alerts for x in a["response_actions"]))}

    # ------------------------------------------------------ 7. adversarial ML
    log("Adversarial evasion attack vs. baseline model ...")
    atk_classes = [CLASSES.index("c2_beacon"), CLASSES.index("data_exfiltration")]
    Xb = Xtr[ytr == 0]
    m_atk = np.isin(yte, atk_classes)
    clean_detect = float((pred[m_atk] != 0).mean())
    Xadv, evaded = evasion_attack(rf.predict_proba, Xte[m_atk], Xb)
    risk_adv_base = risk_score(rf.predict_proba(Xadv)[:, 0], anomaly_pct(tf.transform(Xadv)))
    changed = (np.abs(Xadv - Xte[m_atk]) > 1e-9).mean(0)
    log("Adversarial training (2 rounds) ...")
    rf_adv, hist = adversarial_training(make_rf(SEED + 1), Xtr, ytr, atk_classes, Xb, rounds=2)
    P_adv = rf_adv.predict_proba(Xte)
    pc_adv = per_class(confusion(yte, P_adv.argmax(1), len(CLASSES)), CLASSES)
    log("Adaptive attack vs. hardened model ...")
    Xadv2, evaded2 = evasion_attack(rf_adv.predict_proba, Xte[m_atk], Xb)
    risk_adv2 = risk_score(rf_adv.predict_proba(Xadv2)[:, 0], anomaly_pct(tf.transform(Xadv2)))
    risk_hard_clean = risk_score(P_adv[:, 0], a_te)
    R["adversarial"] = {
        "attacked_samples": int(m_atk.sum()),
        "clean_detection_baseline": clean_detect,
        "evasion_rate_baseline_rf": float(evaded.mean()),
        "evasion_rate_baseline_hybrid": float((risk_adv_base < ALERT_THRESHOLD).mean()),
        "evasion_rate_hardened_rf": float(evaded2.mean()),
        "evasion_rate_hardened_hybrid": float((risk_adv2 < ALERT_THRESHOLD).mean()),
        "train_time_evasion_history": hist,
        "hardened_macro_f1_clean": float(np.mean([v["f1"] for v in pc_adv.values()])),
        "hardened_fpr_clean": binary_at_threshold(yte != 0, risk_hard_clean, ALERT_THRESHOLD)["false_positive_rate"],
        "features_most_manipulated": {FEATURES[j]: round(float(changed[j]), 3) for j in np.argsort(-changed)[:6]},
    }
    a_ = R["adversarial"]
    plots.bars([a_["evasion_rate_baseline_rf"], a_["evasion_rate_baseline_hybrid"],
                a_["evasion_rate_hardened_rf"], a_["evasion_rate_hardened_hybrid"]],
               ["Baseline RF", "Baseline RF\n+ anomaly fusion", "Adversarially\ntrained RF",
                "Adv. trained RF\n+ anomaly fusion"],
               FIG_DIR / "adversarial_evasion.png",
               "Evasion success of a query-based attacker (C2 + exfiltration test windows)",
               "Attack windows that evade alerting (%)",
               colors=[plots.ORANGE, plots.ORANGE, plots.BLUE, plots.BLUE])

    log("Label-flip poisoning demo ...")
    y_pois, nflip = label_flip_poisoning(ytr, c2, 0.4, rng=np.random.default_rng(1))
    rf_p = make_rf()().fit(Xtr, y_pois, n_classes=len(CLASSES))
    rec_p = per_class(confusion(yte, rf_p.predict(Xte), len(CLASSES)), CLASSES)["c2_beacon"]["recall"]
    # mitigation: 3-fold cross-validated label-disagreement filtering. Each 'benign'-labelled
    # training sample is scored by a model that never saw it; if that model is confident it is
    # an attack, the label is treated as suspect and the sample is quarantined for analyst review.
    folds = np.random.default_rng(2).integers(0, 3, len(ytr))
    oof_mal = np.zeros(len(ytr))
    for k_ in range(3):
        m_ = make_rf(SEED + 10 + k_)().fit(Xtr[folds != k_], y_pois[folds != k_], n_classes=len(CLASSES))
        oof_mal[folds == k_] = 1 - m_.predict_proba(Xtr[folds == k_])[:, 0]
    drop = (y_pois == 0) & (oof_mal >= 0.3)
    rf_s = make_rf()().fit(Xtr[~drop], y_pois[~drop], n_classes=len(CLASSES))
    rec_s = per_class(confusion(yte, rf_s.predict(Xte), len(CLASSES)), CLASSES)["c2_beacon"]["recall"]
    flipped = (y_pois != ytr)
    R["poisoning"] = {"flipped_labels": int(nflip), "flip_fraction_of_c2": 0.4,
                      "c2_recall_clean": pc["c2_beacon"]["recall"], "c2_recall_poisoned": rec_p,
                      "c2_recall_after_sanitisation": rec_s,
                      "poisoned_samples_removed": int((drop & flipped).sum()),
                      "genuine_benign_removed": int((drop & ~flipped).sum())}

    with open(OUT_DIR / "metrics.json", "w", encoding="utf-8") as f:
        json.dump(R, f, indent=2, default=float)
    log("Done. Key results:")
    print(json.dumps({"rf_macro_f1": R["rf"]["macro_f1"], "hybrid": R["hybrid"]["at_alert_threshold"],
                      "zero_day": R["zero_day"], "adversarial": {k: v for k, v in R["adversarial"].items()
                                                                 if k.startswith("evasion")},
                      "poisoning": R["poisoning"]}, indent=2, default=float))
    plots.architecture(FIG_DIR / "architecture.png")
    return R


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--regen", action="store_true")
    main(ap.parse_args().regen)
