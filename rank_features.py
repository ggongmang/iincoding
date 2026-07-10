import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.feature_selection import mutual_info_classif, RFE
from xgboost import XGBClassifier
import time
import json

SEED = 42
np.random.seed(SEED)

data = pd.read_pickle("/home/claude/cicids_sample.pkl")

exclude_cols = ["Label", "Binary_Label", "Source_File", "Destination Port"]
feature_cols = [c for c in data.columns if c not in exclude_cols]
print(f"Feature 개수: {len(feature_cols)} (Destination Port 제외 - 공격 유형과 과도하게 상관되어 데이터 누수 우려)")

X = data[feature_cols].values.astype(np.float32)
y = data["Binary_Label"].values

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, stratify=y, random_state=SEED
)
print(f"Train: {X_train.shape}, Test: {X_test.shape}")
print(f"Train 라벨 분포: {np.bincount(y_train)}")
print(f"Test 라벨 분포: {np.bincount(y_test)}")

# ---- Mutual Information 랭킹 ----
t0 = time.time()
mi_scores = mutual_info_classif(X_train, y_train, random_state=SEED, n_neighbors=3)
mi_ranking = np.argsort(-mi_scores)  # 정보량 높은 순
print(f"\nMI 계산 소요시간: {time.time()-t0:.1f}s")
print("MI 상위 10개 feature:", [feature_cols[i] for i in mi_ranking[:10]])

# ---- RFE 랭킹 (경량 XGBoost로 wrapper 방식 단계적 제거) ----
t0 = time.time()
rfe_estimator = XGBClassifier(
    n_estimators=30, max_depth=4, random_state=SEED,
    n_jobs=1, eval_metric="logloss",
)
rfe = RFE(estimator=rfe_estimator, n_features_to_select=10, step=5)
rfe.fit(X_train, y_train)
rfe_ranking = np.argsort(rfe.ranking_)  # rank 1(=선택됨)이 가장 먼저 오도록 정렬
print(f"RFE 계산 소요시간: {time.time()-t0:.1f}s")
print("RFE 상위 10개 feature:", [feature_cols[i] for i in rfe_ranking[:10]])

# 저장
np.save("/home/claude/X_train.npy", X_train)
np.save("/home/claude/X_test.npy", X_test)
np.save("/home/claude/y_train.npy", y_train)
np.save("/home/claude/y_test.npy", y_test)
np.save("/home/claude/mi_ranking.npy", mi_ranking)
np.save("/home/claude/rfe_ranking.npy", rfe_ranking)
with open("/home/claude/feature_cols.json", "w") as f:
    json.dump(feature_cols, f, ensure_ascii=False)

print("\n모든 랭킹 및 데이터 저장 완료")
