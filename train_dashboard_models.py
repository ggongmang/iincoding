import numpy as np
import pandas as pd
import json
import os
from xgboost import XGBClassifier

X_train = np.load("/home/claude/X_train.npy")
X_test = np.load("/home/claude/X_test.npy")
y_train = np.load("/home/claude/y_train.npy")
y_test = np.load("/home/claude/y_test.npy")
mi_ranking = np.load("/home/claude/mi_ranking.npy")
rfe_ranking = np.load("/home/claude/rfe_ranking.npy")
with open("/home/claude/feature_cols.json") as f:
    feature_cols = json.load(f)

K_VALUES = [77, 60, 40, 20, 10]
RANKINGS = {"MI": mi_ranking, "RFE": rfe_ranking}

os.makedirs("/home/claude/models", exist_ok=True)
metadata = {}  # {key: {"features": [...], "idx": [...], "file": "..."}}

for method, ranking in RANKINGS.items():
    for k in K_VALUES:
        idx = ranking[:k]
        selected_features = [feature_cols[i] for i in idx]
        model = XGBClassifier(
            n_estimators=100, max_depth=6, random_state=42,
            n_jobs=1, eval_metric="logloss",
        )
        model.fit(X_train[:, idx], y_train)
        key = f"{method}_k{k}"
        model_path = f"models/{key}.json"
        model.save_model(f"/home/claude/{model_path}")  # XGBoost 네이티브 포맷 (버전/플랫폼 호환)
        metadata[key] = {"features": selected_features, "idx": idx.tolist(), "file": model_path}
        print(f"학습 완료: {key} ({len(selected_features)} features) -> {model_path}")

with open("/home/claude/models/metadata.json", "w", encoding="utf-8") as f:
    json.dump(metadata, f, ensure_ascii=False, indent=2)
print("\n메타데이터 저장 완료: models/metadata.json")

# 시뮬레이션용 스트리밍 버퍼: test set에서 250개 셔플 샘플 (원본 feature 값 + 정답 라벨 포함)
rng = np.random.RandomState(7)
buffer_idx = rng.choice(len(X_test), size=250, replace=False)
stream_df = pd.DataFrame(X_test[buffer_idx], columns=feature_cols)
stream_df["true_label"] = y_test[buffer_idx]
stream_df.to_csv("/home/claude/stream_buffer.csv", index=False)
print("스트리밍 버퍼 저장 완료: stream_buffer.csv (250 rows)")
