import pandas as pd
import numpy as np

np.random.seed(42)

data = pd.read_pickle("/home/claude/cicids_clean_full.pkl")
print(f"원본 정제 데이터: {data.shape}")

# 계산 자원(1 CPU) 제약으로 인해 표본 추출.
# 공격 유형별 비율을 유지한 채(층화추출) benign은 100,000개, attack은 50,000개로 샘플링.
# -> 전체 트래픽 중 정상이 훨씬 많은 현실을 어느 정도 반영하면서도(약 2:1),
#    실험(5 feature 수 x 2 기법 x 5 seed = 50회 학습)이 1 CPU 환경에서 완료 가능한 규모로 축소.

benign = data[data["Binary_Label"] == 0]
attack = data[data["Binary_Label"] == 1]

benign_sample = benign.sample(n=100_000, random_state=42)

# attack은 원래 유형별 비율을 유지하며 총 50,000개로 층화추출
attack_frac = 50_000 / len(attack)
attack_parts = []
for label_val, group in attack.groupby("Label"):
    n = max(1, round(len(group) * attack_frac))
    attack_parts.append(group.sample(n=min(n, len(group)), random_state=42))
attack_sample = pd.concat(attack_parts, ignore_index=True)

sample = pd.concat([benign_sample, attack_sample], ignore_index=True)
sample = sample.sample(frac=1, random_state=42).reset_index(drop=True)  # 셔플

print(f"\n샘플링 후 크기: {sample.shape}")
print(f"라벨(원본) 분포:\n{sample['Label'].value_counts()}")
print(f"\n이진 라벨 분포:\n{sample['Binary_Label'].value_counts()}")

sample.to_pickle("/home/claude/cicids_sample.pkl")
print("\n저장 완료: cicids_sample.pkl")
