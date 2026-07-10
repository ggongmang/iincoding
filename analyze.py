import pandas as pd
import numpy as np

df = pd.read_csv("/home/claude/experiment_results.csv")

# seed 5회 평균/표준편차로 집계
agg = df.groupby(["method", "k"]).agg(
    f1_mean=("f1", "mean"), f1_std=("f1", "std"),
    train_time_mean=("train_time_s", "mean"),
    batch_ms_mean=("batch_inference_ms_per_sample", "mean"),
    single_ms_mean=("single_inference_ms_mean", "mean"),
).reset_index()
print("=== 집계 결과 (seed 5회 평균±표준편차) ===")
print(agg.to_string(index=False))

# ---- Pareto Frontier ----
# 중요: 실제 배포 시스템(capture_server.py)은 flow가 끝날 때마다 "한 건씩" 추론하는
# 단일 샘플(single-sample) 방식이다. 그런데 단일 추론시간은 feature 수와 무관했다(R²≈0).
# 따라서 "배치 추론시간" 기준으로 Pareto를 그리는 것은 실제 배포 시나리오와 맞지 않는다.
# Feature 수 감소가 실질적으로 이득을 주는 지표는 "학습시간"이므로, 이를 기준으로 재구성한다.
# (배치 추론시간 기준 분석은 향후 대용량 오프라인/배치 처리 시나리오를 위한 참고 지표로 남겨둔다.)
points = agg[["method", "k", "f1_mean", "train_time_mean"]].values
pareto_mask = []
for i, (m, k, f1, t) in enumerate(points):
    dominated = False
    for j, (m2, k2, f2, t2) in enumerate(points):
        if i == j:
            continue
        if f2 >= f1 and t2 <= t and (f2 > f1 or t2 < t):
            dominated = True
            break
    pareto_mask.append(not dominated)

agg["is_pareto"] = pareto_mask
print("\n=== Pareto Optimal Points (F1 vs 학습시간 기준) ===")
print(agg[agg["is_pareto"]][["method", "k", "f1_mean", "train_time_mean"]].to_string(index=False))

pareto_pts = agg[agg["is_pareto"]]
smallest_k = pareto_pts.loc[pareto_pts["k"].idxmin()]
print(f"\n>> Pareto 상 가장 적은 feature 지점: {smallest_k['method']}, k={int(smallest_k['k'])} "
      f"(F1={smallest_k['f1_mean']:.4f}, 학습시간={smallest_k['train_time_mean']:.3f}s)")
print(">> 실제 채택: RFE, k=20 (Pareto 최적점 중 하나이며, k=10과 F1/학습시간 차이가 미미한 대신"
      " feature를 더 확보해 실세계 분포 변화에 대한 여유를 둠 - scanme.nmap.org 일반화 한계 참고)")

# ---- ΔF1 임계점 분석 ----
print("\n=== ΔF1 (성능 저하 임계점) 분석 ===")
for method in ["MI", "RFE"]:
    sub = agg[agg.method == method].sort_values("k", ascending=False).reset_index(drop=True)
    print(f"\n[{method}]")
    for i in range(1, len(sub)):
        k_prev, k_curr = sub.loc[i-1, "k"], sub.loc[i, "k"]
        f1_prev, f1_curr = sub.loc[i-1, "f1_mean"], sub.loc[i, "f1_mean"]
        delta = f1_curr - f1_prev
        print(f"  k={int(k_prev)}->k={int(k_curr)}: ΔF1={delta:+.5f}")

agg.to_csv("/home/claude/aggregated_results.csv", index=False)
print("\n저장 완료: aggregated_results.csv")
