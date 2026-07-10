import numpy as np
import pandas as pd
import time
import json
from xgboost import XGBClassifier
from sklearn.metrics import f1_score, accuracy_score, precision_score, recall_score

X_train = np.load("/home/claude/X_train.npy")
X_test = np.load("/home/claude/X_test.npy")
y_train = np.load("/home/claude/y_train.npy")
y_test = np.load("/home/claude/y_test.npy")
mi_ranking = np.load("/home/claude/mi_ranking.npy")
rfe_ranking = np.load("/home/claude/rfe_ranking.npy")
with open("/home/claude/feature_cols.json") as f:
    feature_cols = json.load(f)

print(f"전체 feature 수: {len(feature_cols)}")

K_VALUES = [77, 60, 40, 20, 10]
SEEDS = [42, 123, 777, 2026, 9999]
RANKINGS = {"MI": mi_ranking, "RFE": rfe_ranking}

rng = np.random.RandomState(42)
timing_idx = rng.choice(len(X_test), size=500, replace=False)
X_timing = X_test[timing_idx]
batch_idx = rng.choice(len(X_test), size=10000, replace=False)
X_batch = X_test[batch_idx]

results = []
total_runs = len(RANKINGS) * len(K_VALUES) * len(SEEDS)
run_count = 0
t_start = time.time()

for method, ranking in RANKINGS.items():
    for k in K_VALUES:
        selected_idx = ranking[:k]
        X_train_k = X_train[:, selected_idx]
        X_test_k = X_test[:, selected_idx]
        X_timing_k = X_timing[:, selected_idx]
        X_batch_k = X_batch[:, selected_idx]

        for seed in SEEDS:
            run_count += 1
            model = XGBClassifier(
                n_estimators=100, max_depth=6, random_state=seed,
                n_jobs=1, eval_metric="logloss",
            )

            t0 = time.perf_counter()
            model.fit(X_train_k, y_train)
            train_time = time.perf_counter() - t0

            y_pred = model.predict(X_test_k)
            f1 = f1_score(y_test, y_pred)
            acc = accuracy_score(y_test, y_pred)
            prec = precision_score(y_test, y_pred)
            rec = recall_score(y_test, y_pred)

            for i in range(20):
                model.predict(X_timing_k[i:i+1])
            single_times = []
            for i in range(len(X_timing_k)):
                t0 = time.perf_counter()
                model.predict(X_timing_k[i:i+1])
                single_times.append((time.perf_counter() - t0) * 1000)
            single_times = np.array(single_times)

            model.predict(X_batch_k[:100])
            t0 = time.perf_counter()
            model.predict(X_batch_k)
            batch_total = time.perf_counter() - t0
            batch_per_sample_ms = (batch_total / len(X_batch_k)) * 1000
            batch_throughput = len(X_batch_k) / batch_total

            results.append({
                "method": method, "k": k, "seed": seed,
                "f1": f1, "accuracy": acc, "precision": prec, "recall": rec,
                "train_time_s": train_time,
                "single_inference_ms_mean": single_times.mean(),
                "single_inference_ms_std": single_times.std(),
                "batch_inference_ms_per_sample": batch_per_sample_ms,
                "batch_throughput_samples_per_sec": batch_throughput,
            })
            elapsed = time.time() - t_start
            print(f"[{run_count}/{total_runs}] {method} k={k} seed={seed} "
                  f"F1={f1:.4f} Train={train_time:.2f}s "
                  f"SingleMs={single_times.mean():.4f} BatchMs/sample={batch_per_sample_ms:.5f} "
                  f"(경과 {elapsed:.0f}s)")

results_df = pd.DataFrame(results)
results_df.to_csv("/home/claude/experiment_results.csv", index=False)
print(f"\n전체 실험 완료. 총 소요시간: {time.time()-t_start:.0f}s")
print(results_df.groupby(["method", "k"])[
    ["f1", "train_time_s", "single_inference_ms_mean", "batch_inference_ms_per_sample"]
].mean())
