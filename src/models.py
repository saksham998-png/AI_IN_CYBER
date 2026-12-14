"""ML/DL models implemented in pure NumPy (no scikit-learn dependency).

* RandomForest      - supervised multi-class classifier for *known* attack patterns
* IsolationForest   - unsupervised anomaly detector trained on benign behaviour only
* Autoencoder       - deep (MLP) reconstruction-based anomaly detector, benign only

The APIs mirror scikit-learn (fit / predict_proba / score_samples) so the prototype can be
swapped for sklearn / XGBoost / PyTorch in production without touching the pipeline.
"""
import numpy as np


# =============================================================================
# Random Forest (CART, Gini impurity, class-balanced, bootstrap + feature bagging)
# =============================================================================
class _Tree:
    def __init__(self, max_depth, min_leaf, max_features, n_thresh, rng):
        self.max_depth, self.min_leaf, self.max_features, self.n_thresh, self.rng = \
            max_depth, min_leaf, max_features, n_thresh, rng

    def fit(self, X, Yw, counts):
        feat, thr, left, right, value = [], [], [], [], []

        def new_node():
            feat.append(-1); thr.append(0.0); left.append(-1); right.append(-1); value.append(None)
            return len(feat) - 1

        root = new_node()
        stack = [(root, np.arange(len(X)), 0)]
        d = X.shape[1]
        while stack:
            node, idx, depth = stack.pop()
            Yn = Yw[idx]
            tot = Yn.sum(0)
            value[node] = tot / max(tot.sum(), 1e-12)
            if depth >= self.max_depth or len(idx) < 2 * self.min_leaf or (tot > 0).sum() <= 1:
                continue
            best = (None, None, np.inf)
            parent_gini = 1 - ((tot / tot.sum()) ** 2).sum()
            for j in self.rng.choice(d, self.max_features, replace=False):
                x = X[idx, j]
                lo, hi = x.min(), x.max()
                if lo == hi:
                    continue
                u = np.unique(x)
                if len(u) <= self.n_thresh:
                    t = (u[:-1] + u[1:]) / 2
                else:
                    t = np.unique(np.quantile(x, np.linspace(0.02, 0.98, self.n_thresh)))
                    t = t[t < hi]
                if len(t) == 0:
                    continue
                M = (x[:, None] <= t[None, :])
                nL = M.sum(0)
                ok = (nL >= self.min_leaf) & (len(idx) - nL >= self.min_leaf)
                if not ok.any():
                    continue
                L = M.T.astype(float) @ Yn
                R = tot[None, :] - L
                wl, wr = L.sum(1), R.sum(1)
                gl = 1 - ((L / np.maximum(wl, 1e-12)[:, None]) ** 2).sum(1)
                gr = 1 - ((R / np.maximum(wr, 1e-12)[:, None]) ** 2).sum(1)
                g = (wl * gl + wr * gr) / tot.sum()
                g[~ok] = np.inf
                k = int(np.argmin(g))
                if g[k] < best[2]:
                    best = (j, t[k], g[k])
            if best[0] is None or best[2] >= parent_gini - 1e-9:
                continue
            j, t, _ = best
            m = X[idx, j] <= t
            feat[node], thr[node] = int(j), float(t)
            l, r = new_node(), new_node()
            left[node], right[node] = l, r
            stack.append((l, idx[m], depth + 1))
            stack.append((r, idx[~m], depth + 1))
        self.feat = np.array(feat); self.thr = np.array(thr)
        self.left = np.array(left); self.right = np.array(right)
        self.value = np.vstack(value)
        self.importance = np.zeros(d)
        return self

    def apply(self, X):
        n = len(X)
        idx = np.zeros(n, dtype=int)
        rows = np.arange(n)
        for _ in range(self.max_depth + 1):
            f = self.feat[idx]
            leaf = f < 0
            if leaf.all():
                break
            go_left = X[rows, np.where(leaf, 0, f)] <= self.thr[idx]
            idx = np.where(leaf, idx, np.where(go_left, self.left[idx], self.right[idx]))
        return idx

    def predict_proba(self, X):
        return self.value[self.apply(X)]


class RandomForest:
    def __init__(self, n_estimators=80, max_depth=14, min_samples_leaf=2, max_features="sqrt",
                 n_thresholds=24, class_weight="balanced", random_state=0):
        self.n_estimators, self.max_depth, self.min_leaf = n_estimators, max_depth, min_samples_leaf
        self.max_features, self.n_thresh, self.class_weight = max_features, n_thresholds, class_weight
        self.rng = np.random.default_rng(random_state)

    def fit(self, X, y, n_classes=None):
        X = np.asarray(X, float)
        self.n_classes = n_classes or int(y.max()) + 1
        counts = np.bincount(y, minlength=self.n_classes).astype(float)
        cw = np.where(counts > 0, len(y) / (self.n_classes * np.maximum(counts, 1)), 0) \
            if self.class_weight == "balanced" else np.ones(self.n_classes)
        Y = np.eye(self.n_classes)[y] * cw[y][:, None]
        mf = max(1, int(np.sqrt(X.shape[1]))) if self.max_features == "sqrt" else int(self.max_features)
        self.trees = []
        for _ in range(self.n_estimators):
            b = self.rng.integers(0, len(X), len(X))
            t = _Tree(self.max_depth, self.min_leaf, mf, self.n_thresh, self.rng)
            self.trees.append(t.fit(X[b], Y[b], counts))
        return self

    def predict_proba(self, X):
        X = np.asarray(X, float)
        return np.mean([t.predict_proba(X) for t in self.trees], axis=0)

    def predict(self, X):
        return self.predict_proba(X).argmax(1)


# =============================================================================
# Isolation Forest (Liu, Ting & Zhou, 2008)
# =============================================================================
def _c(n):
    n = np.asarray(n, float)
    out = np.zeros_like(n)
    m = n > 2
    out[m] = 2 * (np.log(n[m] - 1) + 0.5772156649) - 2 * (n[m] - 1) / n[m]
    out[n == 2] = 1.0
    return out


class IsolationForest:
    def __init__(self, n_estimators=200, max_samples=256, random_state=0):
        self.n_estimators, self.psi = n_estimators, max_samples
        self.rng = np.random.default_rng(random_state)

    def _build(self, X):
        limit = int(np.ceil(np.log2(self.psi)))
        feat, thr, left, right, size, depth = [], [], [], [], [], []

        def node(dp):
            feat.append(-1); thr.append(0.0); left.append(-1); right.append(-1); size.append(0); depth.append(dp)
            return len(feat) - 1

        root = node(0)
        stack = [(root, np.arange(len(X)))]
        while stack:
            nd, idx = stack.pop()
            size[nd] = len(idx)
            if len(idx) <= 1 or depth[nd] >= limit:
                continue
            Xi = X[idx]
            span = Xi.max(0) - Xi.min(0)
            cand = np.flatnonzero(span > 0)
            if len(cand) == 0:
                continue
            j = int(self.rng.choice(cand))
            t = self.rng.uniform(Xi[:, j].min(), Xi[:, j].max())
            m = Xi[:, j] < t
            feat[nd], thr[nd] = j, t
            l, r = node(depth[nd] + 1), node(depth[nd] + 1)
            left[nd], right[nd] = l, r
            stack.append((l, idx[m])); stack.append((r, idx[~m]))
        return tuple(np.array(a) for a in (feat, thr, left, right, size, depth))

    def fit(self, X):
        X = np.asarray(X, float)
        self.psi = min(self.psi, len(X))
        self.trees = [self._build(X[self.rng.choice(len(X), self.psi, replace=False)])
                      for _ in range(self.n_estimators)]
        return self

    def score_samples(self, X):
        """Anomaly score in (0,1); higher = more anomalous (paper convention)."""
        X = np.asarray(X, float)
        n = len(X)
        rows = np.arange(n)
        h = np.zeros(n)
        for feat, thr, left, right, size, depth in self.trees:
            idx = np.zeros(n, dtype=int)
            for _ in range(depth.max() + 1):
                f = feat[idx]
                leaf = f < 0
                if leaf.all():
                    break
                go = X[rows, np.where(leaf, 0, f)] < thr[idx]
                idx = np.where(leaf, idx, np.where(go, left[idx], right[idx]))
            h += depth[idx] + _c(size[idx])
        return 2 ** (-(h / len(self.trees)) / _c(np.array([self.psi]))[0])


# =============================================================================
# Deep Autoencoder (MLP, tanh, Adam) - reconstruction error as anomaly score
# =============================================================================
class Autoencoder:
    def __init__(self, layers=(16, 6, 16), lr=2e-3, epochs=80, batch_size=128, l2=1e-5, random_state=0):
        self.hidden, self.lr, self.epochs, self.bs, self.l2 = layers, lr, epochs, batch_size, l2
        self.rng = np.random.default_rng(random_state)

    def _forward(self, X):
        acts = [X]
        for i, (W, b) in enumerate(zip(self.W, self.b)):
            z = acts[-1] @ W + b
            acts.append(np.tanh(z) if i < len(self.W) - 1 else z)
        return acts

    def fit(self, X):
        X = np.asarray(X, float)
        sizes = [X.shape[1], *self.hidden, X.shape[1]]
        self.W = [self.rng.normal(0, np.sqrt(1 / a), (a, b)) for a, b in zip(sizes[:-1], sizes[1:])]
        self.b = [np.zeros(b) for b in sizes[1:]]
        params = self.W + self.b
        m = [np.zeros_like(p) for p in params]
        v = [np.zeros_like(p) for p in params]
        step = 0
        self.loss_curve = []
        for _ in range(self.epochs):
            perm = self.rng.permutation(len(X))
            ep_loss = 0.0
            for s in range(0, len(X), self.bs):
                xb = X[perm[s:s + self.bs]]
                acts = self._forward(xb)
                err = acts[-1] - xb
                ep_loss += (err ** 2).sum()
                delta = 2 * err / len(xb)
                gW, gb = [None] * len(self.W), [None] * len(self.W)
                for i in reversed(range(len(self.W))):
                    gW[i] = acts[i].T @ delta + self.l2 * self.W[i]
                    gb[i] = delta.sum(0)
                    if i > 0:
                        delta = (delta @ self.W[i].T) * (1 - acts[i] ** 2)
                grads = gW + gb
                step += 1
                for k, (p, g) in enumerate(zip(params, grads)):
                    m[k] = 0.9 * m[k] + 0.1 * g
                    v[k] = 0.999 * v[k] + 0.001 * g * g
                    p -= self.lr * (m[k] / (1 - 0.9 ** step)) / (np.sqrt(v[k] / (1 - 0.999 ** step)) + 1e-8)
            self.loss_curve.append(ep_loss / X.size)
        return self

    def score_samples(self, X):
        X = np.asarray(X, float)
        return ((self._forward(X)[-1] - X) ** 2).mean(1)
