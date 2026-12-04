"""Synthetic login data diye ekta choto risk model train kore.
Features: [hour, new_device, new_ip_prefix, failed_logins_last_hour]
Model sudhu advisory. Protocol verification er sathe kono connection nai.
Ei number gulo SYNTHETIC data r result, real accuracy na.
"""
import pickle
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

rng = np.random.default_rng(42)


def normal_logins(n):
    hour = np.clip(rng.normal(14, 4, n), 6, 23).astype(int)
    return np.c_[hour, (rng.random(n) < 0.05).astype(int),
                 (rng.random(n) < 0.10).astype(int), rng.poisson(0.2, n)]


def attack_logins(n):
    return np.c_[rng.integers(0, 6, n), (rng.random(n) < 0.9).astype(int),
                 (rng.random(n) < 0.9).astype(int), rng.poisson(4, n)]


X_norm = normal_logins(2000)
X_att = attack_logins(200)
X_train, X_norm_test = train_test_split(X_norm, test_size=0.3, random_state=1)

model = IsolationForest(n_estimators=100, random_state=1).fit(X_train)
score = lambda X: -model.score_samples(X)   # beshi = beshi anomalous

print("threshold | false step-up rate (normal) | detection rate (attack)")
for thr in (0.50, 0.55, 0.60, 0.65, 0.70):
    fp = (score(X_norm_test) > thr).mean()
    tp = (score(X_att) > thr).mean()
    print(f"  {thr:.2f}    |        {fp:6.1%}              |      {tp:6.1%}")

print("98th percentile of normal training scores:", round(float(np.percentile(score(X_train), 98)), 3))
print("NOTE: synthetic data. Final threshold owner/sir er sathe agree korte hobe.")

with open("risk_model.pkl", "wb") as f:
    pickle.dump(model, f)
print("Saved risk_model.pkl")
