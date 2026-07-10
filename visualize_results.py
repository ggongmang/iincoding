import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.font_manager as fm

fm.fontManager.addfont("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc")
plt.rcParams["font.family"] = "Noto Sans CJK JP"
plt.rcParams["axes.unicode_minus"] = False

agg = pd.read_csv("/home/claude/aggregated_results.csv")

fig, axes = plt.subplots(2, 2, figsize=(13, 10))

colors = {"MI": "#2563eb", "RFE": "#dc2626"}

# 1) F1 vs k
ax = axes[0, 0]
for method in ["MI", "RFE"]:
    sub = agg[agg.method == method].sort_values("k")
    ax.plot(sub["k"], sub["f1_mean"], marker="o", label=method, color=colors[method])
ax.set_xlabel("Feature 개수 (k)")
ax.set_ylabel("F1-score")
ax.set_title("Feature 개수에 따른 F1-score 변화")
ax.legend()
ax.grid(alpha=0.3)

# 2) 학습시간 vs k (회귀선 포함)
ax = axes[0, 1]
for method in ["MI", "RFE"]:
    sub = agg[agg.method == method].sort_values("k")
    ax.plot(sub["k"], sub["train_time_mean"], marker="o", label=method, color=colors[method])
    z = np.polyfit(sub["k"], sub["train_time_mean"], 1)
    ax.plot(sub["k"], np.poly1d(z)(sub["k"]), "--", color=colors[method], alpha=0.4)
ax.set_xlabel("Feature 개수 (k)")
ax.set_ylabel("학습시간 (s)")
ax.set_title("Feature 개수에 따른 학습시간 (선형회귀)")
ax.legend()
ax.grid(alpha=0.3)

# 3) 배치 추론시간 vs k
ax = axes[1, 0]
for method in ["MI", "RFE"]:
    sub = agg[agg.method == method].sort_values("k")
    ax.plot(sub["k"], sub["batch_ms_mean"], marker="o", label=method, color=colors[method])
ax.set_xlabel("Feature 개수 (k)")
ax.set_ylabel("배치 추론시간 (ms/sample)")
ax.set_title("Feature 개수에 따른 배치 처리 추론시간")
ax.legend()
ax.grid(alpha=0.3)

# 4) Pareto Frontier: F1 vs 학습시간 (실시간 배포는 단일추론이라 배치시간 대신 학습시간 사용)
ax = axes[1, 1]
for method in ["MI", "RFE"]:
    sub = agg[agg.method == method]
    ax.scatter(sub["train_time_mean"], sub["f1_mean"], label=method, color=colors[method], s=80)
    for _, row in sub.iterrows():
        ax.annotate(f"k={int(row['k'])}", (row["train_time_mean"], row["f1_mean"]),
                    fontsize=8, xytext=(4, 4), textcoords="offset points")

pareto = agg[agg["is_pareto"]].sort_values("train_time_mean")
ax.plot(pareto["train_time_mean"], pareto["f1_mean"], "k--", alpha=0.6, label="Pareto Frontier")
ax.set_xlabel("학습시간 (s)")
ax.set_ylabel("F1-score")
ax.set_title("F1 vs 학습시간 Trade-off (Pareto Frontier)\n※실시간 단일추론은 feature수와 무관(R²≈0)하여 학습시간 기준으로 분석")
ax.legend()
ax.grid(alpha=0.3)

plt.tight_layout()
plt.savefig("/home/claude/results_visualization.png", dpi=150)
print("저장 완료: results_visualization.png")
