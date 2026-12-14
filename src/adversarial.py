"""Adversarial ML: evasion attack, adversarial training mitigation, and a poisoning demo.

Threat model for the evasion attack (grey/black-box, query access):
  The attacker controls a C2 implant / exfiltration tool and can change *how* it behaves
  (beacon jitter, decoy connections, slower uploads, dictionary-word domains, working hours)
  but must still achieve the goal (e.g. exfil cannot slow by more than 10x). They query the
  detector's verdict and greedily change one behaviour at a time until classified benign.
Constraints are enforced in *problem space* terms (see config.ATTACKER_CONTROLLABLE) and
derived features are kept consistent (out_in_ratio recomputed from bytes).
"""
import numpy as np

from .config import FEATURES, ATTACKER_CONTROLLABLE

IDX = {f: i for i, f in enumerate(FEATURES)}


def _project(Xc, X0, benign_max):
    """Enforce attacker constraints and keep derived features consistent."""
    for f, (direction, min_frac) in ATTACKER_CONTROLLABLE.items():
        j = IDX[f]
        if direction == "up":
            Xc[:, j] = np.maximum(Xc[:, j], X0[:, j])
        elif direction == "down":
            Xc[:, j] = np.minimum(Xc[:, j], X0[:, j])
            if min_frac is not None:
                Xc[:, j] = np.maximum(Xc[:, j], X0[:, j] * min_frac)
    Xc[:, IDX["out_in_ratio"]] = Xc[:, IDX["bytes_out"]] / (Xc[:, IDX["bytes_in"]] + 1.0)
    Xc[:, IDX["ext_dst_ratio"]] = np.clip(Xc[:, IDX["ext_dst_ratio"]], 0, 1)
    Xc[:, IDX["offhours"]] = np.round(np.clip(Xc[:, IDX["offhours"]], 0, 1))
    return Xc


def evasion_attack(proba, X0, X_benign, benign_class=0, max_steps=8):
    """Greedy coordinate search. Returns adversarial X and boolean 'evaded' mask."""
    X0 = np.asarray(X0, float)
    feats = [f for f in ATTACKER_CONTROLLABLE if f != "out_in_ratio"]
    qs = np.quantile(X_benign, [0.1, 0.25, 0.5, 0.75, 0.9], axis=0)
    bmax = X_benign.max(0)
    X = X0.copy()
    done = proba(X).argmax(1) == benign_class
    for _ in range(max_steps):
        active = np.flatnonzero(~done)
        if len(active) == 0:
            break
        cands = []
        for f in feats:
            j = IDX[f]
            for alpha in (0.25, 0.5, 0.75, 1.0):
                cands.append((j, ("interp", alpha)))
            for qi in range(len(qs)):
                cands.append((j, ("q", qi)))
        Xa = X[active]
        batch = np.repeat(Xa, len(cands), axis=0)
        for c, (j, (kind, v)) in enumerate(cands):
            rows = slice(c, None, len(cands))
            if kind == "interp":
                batch[rows, j] = Xa[:, j] + v * (qs[2, j] - Xa[:, j])
            else:
                batch[rows, j] = qs[v, j]
        batch = _project(batch, np.repeat(X0[active], len(cands), axis=0), bmax)
        p = proba(batch)
        mal = 1 - p[:, benign_class]
        mal = mal.reshape(len(active), len(cands))
        best = mal.argmin(1)
        cur = 1 - proba(Xa)[:, benign_class]
        improve = mal[np.arange(len(active)), best] < cur - 1e-9
        chosen = batch.reshape(len(active), len(cands), -1)[np.arange(len(active)), best]
        X[active[improve]] = chosen[improve]
        done = proba(X).argmax(1) == benign_class
        if not improve.any():
            break
    return X, done


def adversarial_training(make_model, X_tr, y_tr, attack_classes, X_benign, rounds=2, rng=None):
    """Iteratively craft evasions against the current model and retrain with true labels."""
    rng = rng or np.random.default_rng(0)
    model = make_model().fit(X_tr, y_tr)
    Xa_all, ya_all = [X_tr], [y_tr]
    history = []
    for r in range(rounds):
        m = np.isin(y_tr, attack_classes)
        idx = np.flatnonzero(m)
        Xadv, evaded = evasion_attack(model.predict_proba, X_tr[idx], X_benign)
        history.append(float(evaded.mean()))
        # keep all perturbed samples (successful or partial) with their TRUE labels
        Xa_all.append(Xadv); ya_all.append(y_tr[idx])
        # mild random jitter augmentation for robustness
        noise = Xadv * (1 + rng.normal(0, 0.05, Xadv.shape))
        Xa_all.append(np.maximum(noise, 0)); ya_all.append(y_tr[idx])
        model = make_model().fit(np.vstack(Xa_all), np.concatenate(ya_all))
    return model, history


def label_flip_poisoning(y_tr, target_class, frac, rng=None, benign_class=0):
    rng = rng or np.random.default_rng(0)
    y = y_tr.copy()
    idx = np.flatnonzero(y == target_class)
    flip = rng.choice(idx, int(len(idx) * frac), replace=False)
    y[flip] = benign_class
    return y, len(flip)
