import pandas as pd
import numpy as np
import gc

np.random.seed(42)

files = {
    "Monday": "/mnt/user-data/uploads/Monday-WorkingHours_pcap_ISCX.csv",
    "Wednesday": "/mnt/user-data/uploads/Wednesday-workingHours_pcap_ISCX.csv",
    "Friday-DDoS": "/mnt/user-data/uploads/Friday-WorkingHours-Afternoon-DDos_pcap_ISCX.csv",
    "Friday-PortScan": "/mnt/user-data/uploads/Friday-WorkingHours-Afternoon-PortScan_pcap_ISCX.csv",
}

dfs = []
for name, path in files.items():
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()  # 컬럼명 앞뒤 공백 제거 (CICIDS2017 고질적 이슈)

    # 메모리 절약: float64 -> float32 다운캐스팅 (1 CPU/4GB RAM 환경 제약 때문)
    float_cols = df.select_dtypes(include=["float64"]).columns
    df[float_cols] = df[float_cols].astype(np.float32)
    int_cols = df.select_dtypes(include=["int64"]).columns
    for c in int_cols:
        df[c] = pd.to_numeric(df[c], downcast="integer")

    df["Source_File"] = name
    print(f"{name}: {df.shape}")
    dfs.append(df)
    gc.collect()

data = pd.concat(dfs, ignore_index=True, copy=False)
del dfs
gc.collect()
print(f"\n합친 전체 크기: {data.shape}")

# 1. 라벨 이진화: BENIGN=0, 나머지(공격)=1
data["Binary_Label"] = (data["Label"] != "BENIGN").astype(np.int8)
print(f"\n원본 라벨 분포:\n{data['Label'].value_counts()}")

# 2. 완전 중복 행 제거
before = len(data)
data = data.drop_duplicates()
gc.collect()
print(f"\n중복 제거: {before} -> {len(data)} ({before - len(data)}개 제거)")

# 3. 무한값(Flow Bytes/s, Flow Packets/s 등에서 0으로 나눠서 발생) 처리
numeric_cols = data.select_dtypes(include=[np.number]).columns
inf_count = int(np.isinf(data[numeric_cols]).sum().sum())
data[numeric_cols] = data[numeric_cols].replace([np.inf, -np.inf], np.nan)
print(f"\n무한값 {inf_count}개를 NaN으로 변환")

# 4. 결측치 처리
before = len(data)
na_count = int(data[numeric_cols].isna().sum().sum())
data = data.dropna(subset=numeric_cols)
print(f"결측치(원래 무한값 포함) {na_count}개 -> 행 {before - len(data)}개 제거")

print(f"\n정제 후 최종 크기: {data.shape}")
print(f"정제 후 라벨 분포:\n{data['Binary_Label'].value_counts()}")

data.to_pickle("/home/claude/cicids_clean_full.pkl")
print("\n저장 완료: cicids_clean_full.pkl")
