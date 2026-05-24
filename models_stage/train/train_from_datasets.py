"""
Обучение Isolation Forest на наборах данных UNSW-NB15 и CIC-IDS2018.
Экспорт модели в JSON-формат, совместимый с IsolationForestClassifier.kt (Android).
"""
import os
import json
import math
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from sklearn.metrics import roc_curve, roc_auc_score

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(os.path.dirname(BASE_DIR))

UNSW_TRAIN   = os.path.join(PROJECT_DIR, "PCAP_train", "UNSW_NB15_training-set.csv")
UNSW_TEST    = os.path.join(PROJECT_DIR, "PCAP_test",  "UNSW_NB15_testing-set.csv")
CIC_2018     = os.path.join(PROJECT_DIR, "PCAP_test",  "02-14-2018.csv")
OUTPUT_MODEL = os.path.join(BASE_DIR, "isolation_forest.json")

# Порядок признаков ДОЛЖЕН совпадать с порядком ключей extractRawFeatures() на Android.
# Scaler использует позиционную индексацию, поэтому порядок критичен.
SCALER_FEATURES = [
    "duration",           "total_packets",       "total_packets_fwd",  "total_packets_bwd",
    "total_bytes",        "total_bytes_fwd",      "total_bytes_bwd",
    "packets_per_sec",    "bytes_per_sec",
    "fwd_packet_size_mean", "fwd_packet_size_std", "fwd_packet_size_max", "fwd_packet_size_min",
    "bwd_packet_size_mean", "bwd_packet_size_std", "bwd_packet_size_max", "bwd_packet_size_min",
    "iat_mean",    "iat_std",    "iat_max",    "iat_min",
    "fwd_iat_mean","fwd_iat_std","fwd_iat_max","fwd_iat_min",
    "bwd_iat_mean","bwd_iat_std","bwd_iat_max","bwd_iat_min",
    "ratio_fwd_bwd_packets", "ratio_fwd_bwd_bytes",
    "syn_count", "ack_count", "fin_count", "rst_count", "psh_count", "urg_count",
]

# Признаки, которые Android всегда возвращает как 0.0 (данные не отслеживаются).
# Нулевая дисперсия после масштабирования → будут отброшены при отборе признаков.
ALWAYS_ZERO = frozenset({
    "fwd_packet_size_max", "bwd_packet_size_max",
    "iat_max",
    "fwd_iat_max", "fwd_iat_min",
    "bwd_iat_mean", "bwd_iat_max", "bwd_iat_min",
    "psh_count", "urg_count",
})


def c_factor(n: int) -> float:
    """Средняя длина пути при неудачном поиске в BST (нормировочная константа Isolation Forest)."""
    if n <= 1:
        return 0.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n


def export_tree(tree, node: int = 0) -> dict:
    left  = tree.children_left[node]
    right = tree.children_right[node]
    d = {
        "feature":        int(tree.feature[node]),
        "threshold":      float(tree.threshold[node]),
        "n_node_samples": int(tree.n_node_samples[node]),
        "left":           None,
        "right":          None,
    }
    if left != -1:
        d["left"]  = export_tree(tree, left)
        d["right"] = export_tree(tree, right)
    return d


def load_unsw(path: str, normal_only: bool = True) -> pd.DataFrame:
    """
    Загрузка UNSW-NB15 и маппинг столбцов на схему признаков Android.
    Единицы: sinpkt/dinpkt/sjit/djit — миллисекунды; sload/dload — бит/с.
    """
    print(f"  Читаем {os.path.basename(path)} ...", end=" ", flush=True)
    df = pd.read_csv(path, low_memory=False)
    if normal_only:
        df = df[df["label"] == 0].copy()
    print(f"{len(df)} строк (только нормальный трафик)" if normal_only else f"{len(df)} строк")

    out = pd.DataFrame(index=df.index)

    dur = df["dur"].clip(lower=0)
    out["duration"]          = np.log1p(dur)  # log1p совпадает с трансформацией Android

    tot_pkts                 = (df["spkts"] + df["dpkts"]).clip(lower=0)
    out["total_packets"]     = np.log1p(tot_pkts)
    out["total_packets_fwd"] = df["spkts"].clip(lower=0).astype(float)
    out["total_packets_bwd"] = df["dpkts"].clip(lower=0).astype(float)

    out["total_bytes"]       = (df["sbytes"] + df["dbytes"]).clip(lower=0).astype(float)
    out["total_bytes_fwd"]   = df["sbytes"].clip(lower=0).astype(float)
    out["total_bytes_bwd"]   = df["dbytes"].clip(lower=0).astype(float)

    out["packets_per_sec"]   = df["rate"].clip(lower=0).astype(float)
    # sload/dload в бит/с → делим на 8 для байт/с
    out["bytes_per_sec"]     = ((df["sload"] + df["dload"]) / 8.0).clip(lower=0)

    out["fwd_packet_size_mean"] = df["smean"].clip(lower=0).astype(float)
    out["fwd_packet_size_std"]  = 0.0  # в UNSW-NB15 недоступно
    out["fwd_packet_size_max"]  = 0.0  # Android всегда 0
    out["fwd_packet_size_min"]  = 0.0  # в UNSW-NB15 недоступно
    out["bwd_packet_size_mean"] = df["dmean"].clip(lower=0).astype(float)
    out["bwd_packet_size_std"]  = 0.0  # в UNSW-NB15 недоступно
    out["bwd_packet_size_max"]  = 0.0  # Android всегда 0
    out["bwd_packet_size_min"]  = 0.0  # в UNSW-NB15 недоступно

    # IAT: миллисекунды → секунды (совпадает с /1000.0 в Android)
    sinpkt_s = df["sinpkt"].clip(lower=0) / 1000.0
    dinpkt_s = df["dinpkt"].clip(lower=0) / 1000.0
    sjit_s   = df["sjit"].clip(lower=0)   / 1000.0  # jitter ≈ std IAT
    djit_s   = df["djit"].clip(lower=0)   / 1000.0

    out["iat_mean"]     = (sinpkt_s + dinpkt_s) / 2.0
    out["iat_std"]      = (sjit_s   + djit_s)   / 2.0
    out["iat_max"]      = 0.0  # Android всегда 0
    out["iat_min"]      = 0.0  # в UNSW-NB15 недоступно
    out["fwd_iat_mean"] = sinpkt_s
    out["fwd_iat_std"]  = sjit_s
    out["fwd_iat_max"]  = 0.0  # Android всегда 0
    out["fwd_iat_min"]  = 0.0  # Android всегда 0
    out["bwd_iat_mean"] = 0.0  # Android всегда 0
    out["bwd_iat_std"]  = djit_s   # backward jitter (djit) — ключевой признак для UNSW атак
    out["bwd_iat_max"]  = 0.0  # Android всегда 0
    out["bwd_iat_min"]  = 0.0  # Android всегда 0

    bwd_safe = df["dpkts"].replace(0, 1)
    out["ratio_fwd_bwd_packets"] = (df["spkts"] / bwd_safe).clip(lower=0)
    bwd_bytes_safe = df["dbytes"].replace(0, 1)
    out["ratio_fwd_bwd_bytes"]   = (df["sbytes"] / bwd_bytes_safe).clip(lower=0)

    # TCP-флаги недоступны как счётчики в UNSW-NB15
    out["syn_count"] = 0.0
    out["ack_count"] = 0.0
    out["fin_count"] = 0.0
    out["rst_count"] = 0.0
    out["psh_count"] = 0.0  # Android всегда 0
    out["urg_count"] = 0.0  # Android всегда 0

    return out[SCALER_FEATURES]


# Только нужные столбцы CIC — экономит память при чтении файла 342 МБ
_CIC_COLS = [
    "Flow Duration",
    "Tot Fwd Pkts", "Tot Bwd Pkts",
    "TotLen Fwd Pkts", "TotLen Bwd Pkts",
    "Fwd Pkt Len Mean", "Fwd Pkt Len Std", "Fwd Pkt Len Min",
    "Bwd Pkt Len Mean", "Bwd Pkt Len Std", "Bwd Pkt Len Min",
    "Flow Byts/s", "Flow Pkts/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Min",
    "Fwd IAT Mean", "Fwd IAT Std",
    "Bwd IAT Std",
    "FIN Flag Cnt", "SYN Flag Cnt", "RST Flag Cnt", "ACK Flag Cnt",
    "Label",
]


def load_cic(path: str, normal_only: bool = True) -> pd.DataFrame:
    """
    Загрузка CIC-IDS2018 и маппинг столбцов на схему признаков Android.
    Единицы: Flow Duration и IAT — микросекунды.
    """
    print(f"  Читаем {os.path.basename(path)} (может занять некоторое время) ...", end=" ", flush=True)
    df = pd.read_csv(path, usecols=_CIC_COLS, low_memory=False)
    # CIC иногда содержит пробелы в названиях столбцов
    df.columns = df.columns.str.strip()
    if normal_only:
        df = df[df["Label"].str.strip() == "Benign"].copy()
    df.drop(columns=["Label"], inplace=True)
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    print(f"{len(df)} строк (только Benign)" if normal_only else f"{len(df)} строк")

    out = pd.DataFrame(index=df.index)

    # Длительность: микросекунды → секунды → log1p
    dur_s = (df["Flow Duration"].clip(lower=0) / 1e6)
    out["duration"]          = np.log1p(dur_s)

    tot_pkts                 = (df["Tot Fwd Pkts"] + df["Tot Bwd Pkts"]).clip(lower=0)
    out["total_packets"]     = np.log1p(tot_pkts)
    out["total_packets_fwd"] = df["Tot Fwd Pkts"].clip(lower=0).astype(float)
    out["total_packets_bwd"] = df["Tot Bwd Pkts"].clip(lower=0).astype(float)

    out["total_bytes"]       = (df["TotLen Fwd Pkts"] + df["TotLen Bwd Pkts"]).clip(lower=0)
    out["total_bytes_fwd"]   = df["TotLen Fwd Pkts"].clip(lower=0).astype(float)
    out["total_bytes_bwd"]   = df["TotLen Bwd Pkts"].clip(lower=0).astype(float)

    out["packets_per_sec"]   = df["Flow Pkts/s"].clip(lower=0)
    out["bytes_per_sec"]     = df["Flow Byts/s"].clip(lower=0)

    out["fwd_packet_size_mean"] = df["Fwd Pkt Len Mean"].clip(lower=0)
    out["fwd_packet_size_std"]  = df["Fwd Pkt Len Std"].clip(lower=0)
    out["fwd_packet_size_max"]  = 0.0  # Android всегда 0
    out["fwd_packet_size_min"]  = df["Fwd Pkt Len Min"].clip(lower=0)
    out["bwd_packet_size_mean"] = df["Bwd Pkt Len Mean"].clip(lower=0)
    out["bwd_packet_size_std"]  = df["Bwd Pkt Len Std"].clip(lower=0)
    out["bwd_packet_size_max"]  = 0.0  # Android всегда 0
    out["bwd_packet_size_min"]  = df["Bwd Pkt Len Min"].clip(lower=0)

    # IAT: микросекунды → секунды
    out["iat_mean"]     = df["Flow IAT Mean"].clip(lower=0) / 1e6
    out["iat_std"]      = df["Flow IAT Std"].clip(lower=0)  / 1e6
    out["iat_max"]      = 0.0  # Android всегда 0
    out["iat_min"]      = df["Flow IAT Min"].clip(lower=0)  / 1e6
    out["fwd_iat_mean"] = df["Fwd IAT Mean"].clip(lower=0)  / 1e6
    out["fwd_iat_std"]  = df["Fwd IAT Std"].clip(lower=0)   / 1e6
    out["fwd_iat_max"]  = 0.0  # Android всегда 0
    out["fwd_iat_min"]  = 0.0  # Android всегда 0
    out["bwd_iat_mean"] = 0.0  # Android всегда 0
    out["bwd_iat_std"]  = df["Bwd IAT Std"].clip(lower=0) / 1e6  # backward jitter
    out["bwd_iat_max"]  = 0.0  # Android всегда 0
    out["bwd_iat_min"]  = 0.0  # Android всегда 0

    bwd_pkts_safe  = df["Tot Bwd Pkts"].replace(0, 1)
    bwd_bytes_safe = df["TotLen Bwd Pkts"].replace(0, 1)
    out["ratio_fwd_bwd_packets"] = (df["Tot Fwd Pkts"]    / bwd_pkts_safe).clip(lower=0)
    out["ratio_fwd_bwd_bytes"]   = (df["TotLen Fwd Pkts"] / bwd_bytes_safe).clip(lower=0)

    out["syn_count"] = df["SYN Flag Cnt"].clip(lower=0).astype(float)
    out["ack_count"] = df["ACK Flag Cnt"].clip(lower=0).astype(float)
    out["fin_count"] = df["FIN Flag Cnt"].clip(lower=0).astype(float)
    out["rst_count"] = df["RST Flag Cnt"].clip(lower=0).astype(float)
    out["psh_count"] = 0.0  # Android всегда 0
    out["urg_count"] = 0.0  # Android всегда 0

    return out[SCALER_FEATURES]


def main():
    print("=" * 64)
    print("  Обучение Isolation Forest (размеченные наборы данных)")
    print("=" * 64)

    print("\n[1/7] Загрузка наборов данных")
    frames = []

    if os.path.isfile(UNSW_TRAIN):
        frames.append(load_unsw(UNSW_TRAIN, normal_only=True))
    else:
        print(f"  WARN: {UNSW_TRAIN} не найден, пропускаем")

    if os.path.isfile(CIC_2018):
        frames.append(load_cic(CIC_2018, normal_only=True))
    else:
        print(f"  WARN: {CIC_2018} не найден, пропускаем")

    if not frames:
        raise RuntimeError("Наборы данных не найдены. Проверьте пути.")

    print("\n[2/7] Объединение и очистка данных")
    df = pd.concat(frames, ignore_index=True)
    del frames
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    before = len(df)
    df.dropna(inplace=True)
    print(f"  Удалено {before - len(df)} строк с NaN/Inf")
    df = df.clip(lower=0)
    print(f"  Итоговый датасет: {len(df):,} строк x {len(SCALER_FEATURES)} признаков")

    print("\n[3/7] Обучение RobustScaler")
    X_all = df[SCALER_FEATURES].values.astype(np.float64)
    scaler = RobustScaler()
    X_scaled = scaler.fit_transform(X_all)
    df_scaled = pd.DataFrame(X_scaled, columns=SCALER_FEATURES)
    print(f"  Scaler обучен на {len(SCALER_FEATURES)} признаках")

    print("\n[4/7] Отбор признаков")

    # Признаки Android-нулей: нулевая дисперсия после масштабирования
    drop_always_zero = sorted(ALWAYS_ZERO)

    remaining = [f for f in SCALER_FEATURES if f not in ALWAYS_ZERO]

    stds = df_scaled[remaining].std()
    drop_low_var = stds[stds < 1e-5].index.tolist()
    remaining = [f for f in remaining if f not in drop_low_var]

    corr = df_scaled[remaining].corr().abs()
    upper = corr.where(np.triu(np.ones(corr.shape), k=1).astype(bool))
    drop_corr = [col for col in upper.columns if (upper[col] > 0.90).any()]
    remaining = [f for f in remaining if f not in drop_corr]

    model_features = remaining
    all_dropped = set(drop_always_zero + drop_low_var + drop_corr)

    print(f"  Android-нули:        {drop_always_zero}")
    print(f"  Низкая дисперсия:    {drop_low_var}")
    print(f"  Высокая корреляция:  {drop_corr}")
    print(f"  Признаки модели ({len(model_features)}): {model_features}")

    print("\n[5/7] Обучение Isolation Forest")
    X = df_scaled[model_features].values.astype(np.float64)
    model = IsolationForest(
        n_estimators=100,
        max_samples=1024,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X)

    scores = model.score_samples(X)
    threshold = float(np.percentile(scores, 5))
    print(f"  Диапазон скоров:        [{scores.min():.4f}, {scores.max():.4f}]")
    print(f"  Порог (5-й процентиль): {threshold:.4f}")
    print(f"  Аномалий в обучении:    {(scores < threshold).sum():,} ({(scores < threshold).mean()*100:.1f}%)")

    TARGET_FPR = 0.10  # максимально допустимый FPR в продакшне

    print("\n[6/7] Калибровка порога по размеченному UNSW-NB15 тесту")
    print(f"  Цель: максимальный Recall при FPR <= {TARGET_FPR*100:.0f}%")
    if os.path.isfile(UNSW_TEST):
        df_raw_test = pd.read_csv(UNSW_TEST, low_memory=False)
        df_test = load_unsw(UNSW_TEST, normal_only=False)
        df_test.replace([np.inf, -np.inf], np.nan, inplace=True)
        df_test.dropna(inplace=True)
        df_test = df_test.clip(lower=0)

        valid_idx = df_test.index
        y_test = df_raw_test["label"].values[valid_idx]

        X_test_sc = scaler.transform(df_test[SCALER_FEATURES].values.astype(np.float64))
        df_test_sc = pd.DataFrame(X_test_sc, columns=SCALER_FEATURES)
        X_test = df_test_sc[model_features].values.astype(np.float64)

        scores_test = model.score_samples(X_test)

        fpr_arr, tpr_arr, thresh_arr = roc_curve(y_test, -scores_test)
        auc = roc_auc_score(y_test, -scores_test)

        # Максимальный Recall (TPR) в зоне FPR <= TARGET_FPR
        mask = fpr_arr <= TARGET_FPR
        best_idx = int(np.argmax(tpr_arr[mask]))
        threshold_roc = float(-thresh_arr[mask][best_idx])

        flags = scores_test < threshold_roc
        tp = int(((y_test == 1) & flags).sum())
        fp = int(((y_test == 0) & flags).sum())
        fn = int(((y_test == 1) & ~flags).sum())
        tn = int(((y_test == 0) & ~flags).sum())
        p   = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        r   = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1  = 2 * p * r / (p + r) if (p + r) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

        print(f"  ROC-AUC: {auc:.4f}")
        print(f"  Порог 5-й перц.: {threshold:.4f}  ->  порог ROC@{TARGET_FPR*100:.0f}%FPR: {threshold_roc:.4f}")
        print(f"  Recall: {r*100:.1f}%  Precision: {p*100:.1f}%  F1: {f1:.3f}  FPR: {fpr*100:.1f}%")
        print(f"  TP={tp:,}  FP={fp:,}  FN={fn:,}  TN={tn:,}")
        threshold = threshold_roc
    else:
        print(f"  WARN: {UNSW_TEST} не найден, используем 5-й процентиль")

    print("\n[7/7] Экспорт модели в JSON")

    scaler_block = {
        "feature_names":        SCALER_FEATURES,
        "center":               scaler.center_.tolist(),
        "scale":                scaler.scale_.tolist(),
        "dropped_correlated":   drop_corr + drop_always_zero,
        "dropped_low_variance": drop_low_var,
    }

    trees_data = [export_tree(est.tree_) for est in model.estimators_]

    output = {
        "feature_names": model_features,
        "n_estimators":  model.n_estimators,
        "max_samples":   int(model.max_samples_),
        "contamination": model.contamination,
        "threshold":     threshold,
        "c_max_samples": c_factor(int(model.max_samples_)),
        "scaler":        scaler_block,
        "trees":         trees_data,
    }

    with open(OUTPUT_MODEL, "w") as f:
        json.dump(output, f, separators=(",", ":"))

    size_kb = os.path.getsize(OUTPUT_MODEL) / 1024
    print(f"\n  Сохранено: {OUTPUT_MODEL}")
    print(f"  Размер файла: {size_kb:.1f} КБ")
    print(f"  Признаков модели: {len(model_features)}")
    print(f"  Признаков scaler: {len(SCALER_FEATURES)}")
    print(f"  Деревьев: {len(trees_data)}")

    print("\n" + "=" * 64)
    print("  Обучение завершено.")
    print("=" * 64)

    return OUTPUT_MODEL


if __name__ == "__main__":
    main()
