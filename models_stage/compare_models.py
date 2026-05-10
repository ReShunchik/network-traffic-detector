"""
Сравнение Isolation Forest и автоэнкодера на размеченном тестовом наборе UNSW-NB15.

Вывод:
  - Общие метрики при фиксированном пороге (тот же FPR, что при обучении)
  - Общие метрики при оптимальном пороге (калибровка на 20% валидации)
  - Обнаружение по категориям атак
  - Перекрытие распределений скоров

Запуск:
    python models_stage/compare_models.py
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'train'))
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'

import json
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    roc_auc_score, average_precision_score,
    precision_recall_curve,
)
import tensorflow as tf
from tensorflow import keras
tf.get_logger().setLevel('ERROR')

from train_from_datasets import load_unsw, load_cic, SCALER_FEATURES

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BASE_DIR)

IF_JSON      = os.path.join(BASE_DIR, 'train',             'isolation_forest.json')
AE_JSON      = os.path.join(BASE_DIR, 'train_autoencoder', 'autoencoder.json')
AE_KERAS     = os.path.join(BASE_DIR, 'train_autoencoder', 'autoencoder.keras')
UNSW_TRAIN   = os.path.join(PROJECT_DIR, 'PCAP_train', 'UNSW_NB15_training-set.csv')
UNSW_TEST    = os.path.join(PROJECT_DIR, 'PCAP_test',  'UNSW_NB15_testing-set.csv')
CIC_2018     = os.path.join(PROJECT_DIR, 'PCAP_test',  '02-14-2018.csv')

print('=' * 70)
print('  СРАВНЕНИЕ МОДЕЛЕЙ: Isolation Forest vs Автоэнкодер')
print('  Тестовый набор: UNSW-NB15 (размеченные потоки)')
print('=' * 70)

print('\n[1/5] Загрузка конфигураций моделей')
with open(IF_JSON) as f:
    if_cfg = json.load(f)

scaler_center  = np.array(if_cfg['scaler']['center'])
scaler_scale   = np.array(if_cfg['scaler']['scale'])
model_features = if_cfg['feature_names']
if_threshold   = if_cfg['threshold']  # меньше = аномальнее (соглашение IF)

with open(AE_JSON) as f:
    ae_cfg = json.load(f)
ae_threshold_err = ae_cfg['threshold']

print(f'  IF  признаков: {len(model_features)}  |  порог: {if_threshold:.4f}')
print(f'  AE  признаков: {ae_cfg["n_features"]}  |  порог: {ae_threshold_err:.6f} (MSE)')

print('\n[2/5] Загрузка тестового набора UNSW-NB15')
df_raw  = pd.read_csv(UNSW_TEST, low_memory=False)
df_feat = load_unsw(UNSW_TEST, normal_only=False)

label_col  = df_raw['label'].values
attack_col = (df_raw['attack_cat'].fillna('Normal').str.strip().values
              if 'attack_cat' in df_raw.columns
              else np.where(df_raw['label'].values == 0, 'Normal', 'Unknown'))

df_feat.replace([np.inf, -np.inf], np.nan, inplace=True)
df_feat.dropna(subset=SCALER_FEATURES, inplace=True)
df_feat[SCALER_FEATURES] = df_feat[SCALER_FEATURES].clip(lower=0)

valid_idx = df_feat.index
df_feat['label']      = label_col[valid_idx]
df_feat['attack_cat'] = attack_col[valid_idx]

print(f'  Строк: {len(df_feat):,}  |  Нормальных: {(df_feat["label"]==0).sum():,}  |  Атак: {(df_feat["label"]==1).sum():,}')
cats = df_feat[df_feat['label']==1]['attack_cat'].value_counts()
print(f'  Категории атак: {cats.to_dict()}')

y_true   = df_feat['label'].values
atk_cats = df_feat['attack_cat'].values

X_sc = (df_feat[SCALER_FEATURES].values.astype(np.float64) - scaler_center) / scaler_scale
df_sc = pd.DataFrame(X_sc, columns=SCALER_FEATURES)
X = df_sc[model_features].values.astype(np.float64)

print('\n[3/5] Переобучение Isolation Forest (детерминированно, random_state=42)')
frames = []
frames.append(load_unsw(UNSW_TRAIN, normal_only=True))
frames.append(load_cic(CIC_2018,   normal_only=True))
df_train = pd.concat(frames, ignore_index=True)
df_train.replace([np.inf, -np.inf], np.nan, inplace=True)
df_train.dropna(inplace=True)
df_train = df_train.clip(lower=0)
X_tr_sc  = (df_train[SCALER_FEATURES].values.astype(np.float64) - scaler_center) / scaler_scale
df_tr_sc = pd.DataFrame(X_tr_sc, columns=SCALER_FEATURES)
X_train  = df_tr_sc[model_features].values.astype(np.float64)

if_clf = IsolationForest(
    n_estimators=100, max_samples=256, contamination=0.05,
    random_state=42, n_jobs=-1,
)
if_clf.fit(X_train)
# IF: меньший скор = более аномально; флаг если score < threshold
if_scores = if_clf.score_samples(X)
print(f'  Диапазон скоров IF: [{if_scores.min():.4f}, {if_scores.max():.4f}]')

print('\n[4/5] Загрузка автоэнкодера и расчёт ошибок реконструкции')
ae = keras.models.load_model(AE_KERAS)
X_f32 = X.astype(np.float32)
recon = ae.predict(X_f32, batch_size=1024, verbose=0)
ae_errors = np.mean((X_f32 - recon) ** 2, axis=1)
print(f'  Диапазон ошибок AE: [{ae_errors.min():.6f}, {ae_errors.max():.6f}]')

# Оптимальный порог: калибровка на 20% валидации, оценка на оставшихся 80%
rng      = np.random.RandomState(42)
val_idx  = rng.choice(len(y_true), len(y_true) // 5, replace=False)
val_mask = np.zeros(len(y_true), dtype=bool)
val_mask[val_idx] = True
tst_mask = ~val_mask

def find_best_threshold_f1(scores_higher_is_bad, y, mask):
    """Находит порог на скоре аномалии, максимизирующий F1 на подмножестве mask."""
    prec, rec, thresh = precision_recall_curve(y[mask], scores_higher_is_bad[mask])
    f1s = 2 * prec * rec / (prec + rec + 1e-9)
    best = np.argmax(f1s)
    return float(thresh[best])

# find_best_threshold_f1 работает с "чем выше — тем аномальнее",
# поэтому для IF инвертируем знак скора
if_opt = find_best_threshold_f1(-if_scores, y_true, val_mask)
ae_opt = find_best_threshold_f1(ae_errors,  y_true, val_mask)

if_opt_threshold = -if_opt
ae_opt_threshold = ae_opt

print(f'\n  Оптимальный порог IF: {if_opt_threshold:.4f}  (фиксированный: {if_threshold:.4f})')
print(f'  Оптимальный порог AE: {ae_opt_threshold:.6f}  (фиксированный: {ae_threshold_err:.6f})')

def metrics(name, flag_mask, y, mask=None):
    if mask is not None:
        flag_mask = flag_mask[mask]
        y         = y[mask]
    tp = int(((y == 1) & flag_mask).sum())
    fp = int(((y == 0) & flag_mask).sum())
    fn = int(((y == 1) & ~flag_mask).sum())
    tn = int(((y == 0) & ~flag_mask).sum())
    prec  = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec   = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1    = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    fpr   = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return dict(name=name, tp=tp, fp=fp, fn=fn, tn=tn,
                prec=prec, rec=rec, f1=f1, fpr=fpr)

def auc_metrics(scores_higher_bad, y, mask=None):
    if mask is not None:
        scores_higher_bad = scores_higher_bad[mask]
        y                 = y[mask]
    return (
        float(roc_auc_score(y, scores_higher_bad)),
        float(average_precision_score(y, scores_higher_bad)),
    )

print('\n[5/5] Оценка')

if_flag_fixed = if_scores < if_threshold
ae_flag_fixed = ae_errors > ae_threshold_err
if_flag_opt   = if_scores < if_opt_threshold
ae_flag_opt   = ae_errors > ae_opt_threshold

results = {
    'IF (фикс. порог)':  (metrics('IF fixed',   if_flag_fixed, y_true, tst_mask),
                          auc_metrics(-if_scores, y_true, tst_mask)),
    'AE (фикс. порог)':  (metrics('AE fixed',   ae_flag_fixed, y_true, tst_mask),
                          auc_metrics(ae_errors,  y_true, tst_mask)),
    'IF (опт. порог)':   (metrics('IF optimal', if_flag_opt,   y_true, tst_mask),
                          auc_metrics(-if_scores, y_true, tst_mask)),
    'AE (опт. порог)':   (metrics('AE optimal', ae_flag_opt,   y_true, tst_mask),
                          auc_metrics(ae_errors,  y_true, tst_mask)),
}

n_test = int(tst_mask.sum())
n_norm = int(((y_true == 0) & tst_mask).sum())
n_atk  = int(((y_true == 1) & tst_mask).sum())

sep = '-' * 70

print('\n' + '=' * 70)
print(f'  РЕЗУЛЬТАТЫ  (оценочная выборка: {n_test:,} потоков | Норм: {n_norm:,} | Атак: {n_atk:,})')
print('  20% использовано для калибровки порога; метрики — на оставшихся 80%')
print('=' * 70)

header = f"  {'Модель':<22} {'Recall':>7} {'Precision':>10} {'F1':>7} {'FPR':>7} {'ROC-AUC':>9} {'PR-AUC':>8}"
print()
print(header)
print('  ' + sep[2:])
for label, (m, (auc_roc, auc_pr)) in results.items():
    print(f"  {label:<22} {m['rec']*100:>6.1f}%  {m['prec']*100:>9.1f}%  "
          f"{m['f1']:>6.3f}  {m['fpr']*100:>6.1f}%  {auc_roc:>8.4f}  {auc_pr:>7.4f}")

print()
print('  Матрицы ошибок (оценочная выборка, 80%):')
for label, (m, _) in results.items():
    print(f'\n  [{label}]')
    print(f'    TP={m["tp"]:,}  FP={m["fp"]:,}  FN={m["fn"]:,}  TN={m["tn"]:,}')

print()
print('=' * 70)
print('  ОБНАРУЖЕНИЕ ПО КАТЕГОРИЯМ АТАК  (оптимальный порог)')
print('=' * 70)

atk_only_mask = (y_true == 1) & tst_mask
cats_in_test  = np.unique(atk_cats[atk_only_mask])

header2 = f"  {'Категория':<20} {'Кол-во':>6}  {'IF detect':>10}  {'AE detect':>10}  {'Лучший':>7}"
print()
print(header2)
print('  ' + '-' * 60)
for cat in sorted(cats_in_test):
    cat_mask = atk_only_mask & (atk_cats == cat)
    n        = cat_mask.sum()
    if n == 0:
        continue
    if_rec = (if_flag_opt & cat_mask).sum() / n
    ae_rec = (ae_flag_opt & cat_mask).sum() / n
    winner = 'IF' if if_rec > ae_rec else ('AE' if ae_rec > if_rec else 'tie')
    marker = '<--' if winner == 'AE' else ''
    print(f'  {cat:<20} {n:>6,}   {if_rec*100:>8.1f}%   {ae_rec*100:>8.1f}%   {winner:>5} {marker}')

print()
print('=' * 70)
print('  РАЗДЕЛЕНИЕ СКОРОВ  (выше = лучше разделяет модель)')
print('  ROC-AUC > 0.85: хорошо  |  0.70-0.85: умеренно  |  <0.70: плохо')
print('=' * 70)
_, (if_auc, _) = results['IF (опт. порог)']
_, (ae_auc, _) = results['AE (опт. порог)']
print(f'\n  IF ROC-AUC: {if_auc:.4f}')
print(f'  AE ROC-AUC: {ae_auc:.4f}')
delta = ae_auc - if_auc
sign  = '+' if delta >= 0 else ''
print(f'  Разница (AE - IF): {sign}{delta:.4f}')

for name, sc_bad, opt_flag in [
    ('IF', -if_scores, if_flag_opt),
    ('AE', ae_errors,  ae_flag_opt),
]:
    sc_n = sc_bad[(y_true == 0) & tst_mask]
    sc_a = sc_bad[(y_true == 1) & tst_mask]
    print(f'\n  {name} скор (выше = аномальнее):')
    print(f'    Нормальные  p50={np.percentile(sc_n,50):.4f}  p95={np.percentile(sc_n,95):.4f}')
    print(f'    Атаки       p50={np.percentile(sc_a,50):.4f}  p95={np.percentile(sc_a,95):.4f}')
    overlap = (sc_a < np.percentile(sc_n, 95)).mean()
    print(f'    Атаки ниже p95 нормальных (зона необнаружения): {overlap*100:.1f}%')

print()
print('=' * 70)
print('  Сравнение завершено.')
print('=' * 70)
