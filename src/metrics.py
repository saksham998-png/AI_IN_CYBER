"""Evaluation metrics (NumPy)."""
import numpy as np


def confusion(y, p, k):
    M = np.zeros((k, k), dtype=int)
    np.add.at(M, (y, p), 1)
    return M


def per_class(M, names):
    out = {}
    for i, n in enumerate(names):
        tp = M[i, i]
        prec = tp / M[:, i].sum() if M[:, i].sum() else 0.0
        rec = tp / M[i].sum() if M[i].sum() else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        out[n] = {"precision": float(prec), "recall": float(rec), "f1": float(f1), "support": int(M[i].sum())}
    return out


def roc_auc(y_true, score):
    y_true = np.asarray(y_true).astype(bool)
    order = np.argsort(score)
    ranks = np.empty(len(score))
    ranks[order] = np.arange(1, len(score) + 1)
    # average ranks for ties
    s = np.asarray(score)[order]
    i = 0
    while i < len(s):
        j = i
        while j + 1 < len(s) and s[j + 1] == s[i]:
            j += 1
        if j > i:
            ranks[order[i:j + 1]] = (i + j + 2) / 2
        i = j + 1
    npos, nneg = y_true.sum(), (~y_true).sum()
    return float((ranks[y_true].sum() - npos * (npos + 1) / 2) / (npos * nneg))


def average_precision(y_true, score):
    y_true = np.asarray(y_true).astype(bool)
    o = np.argsort(-np.asarray(score), kind="stable")
    t = y_true[o]
    tp = np.cumsum(t)
    prec = tp / np.arange(1, len(t) + 1)
    return float((prec * t).sum() / max(t.sum(), 1))


def binary_at_threshold(y_true, score, thr):
    y_true = np.asarray(y_true).astype(bool)
    pred = np.asarray(score) >= thr
    tp = (pred & y_true).sum(); fp = (pred & ~y_true).sum()
    fn = (~pred & y_true).sum(); tn = (~pred & ~y_true).sum()
    return {"detection_rate": float(tp / max(tp + fn, 1)), "false_positive_rate": float(fp / max(fp + tn, 1)),
            "precision": float(tp / max(tp + fp, 1)), "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn)}
