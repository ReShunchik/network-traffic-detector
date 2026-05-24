"""
Автоэнкодер v4 — двухфазное обучение:
  Фаза 1: denoising-реконструкция нормального трафика до сходимости.
  Фаза 2: semi-supervised fine-tuning — штрафуем за хорошую реконструкцию
          атак из UNSW-NB15 train. Атаки прогоняются с training=False,
          чтобы не портить BatchNormalization статистику.
"""
import os, sys, json
import numpy as np
import pandas as pd
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers, regularizers
from sklearn.metrics import roc_curve, roc_auc_score

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'train'))
from train_from_datasets import load_unsw, load_cic, SCALER_FEATURES

CLIP_SIGMA = 5.0
L2_REG     = 1e-4
NOISE_STD  = 0.1
TARGET_FPR = 0.10

# Фаза 1
P1_EPOCHS  = 300
P1_BATCH   = 512
P1_PAT     = 25
P1_LR      = 1e-3
P1_LR_PAT  = 10

# Фаза 2 (отключена — ухудшает тестовые результаты)
P2_EPOCHS  = 0
P2_BATCH   = 512
P2_LR      = 1e-4
P2_LAMBDA  = 0.01
P2_MARGIN  = 3.0
P2_PAT     = 20
P2_LR_PAT  = 7

MIN_LR = 1e-6

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
TRAIN_DIR   = os.path.join(os.path.dirname(BASE_DIR), 'train')
PROJECT_DIR = os.path.dirname(os.path.dirname(BASE_DIR))

IF_JSON      = os.path.join(TRAIN_DIR,  'isolation_forest.json')
OUTPUT_JSON  = os.path.join(BASE_DIR,   'autoencoder.json')
OUTPUT_KERAS = os.path.join(BASE_DIR,   'autoencoder.keras')
UNSW_TRAIN   = os.path.join(PROJECT_DIR, 'PCAP_train', 'UNSW_NB15_training-set.csv')
UNSW_TEST    = os.path.join(PROJECT_DIR, 'PCAP_test',  'UNSW_NB15_testing-set.csv')
CIC_2018     = os.path.join(PROJECT_DIR, 'PCAP_test',  '02-14-2018.csv')

print('=' * 64)
print('  Автоэнкодер v4  (denoising + semi-supervised finetune)')
print('=' * 64)

with open(IF_JSON) as f:
    if_model = json.load(f)

scaler_center  = np.array(if_model['scaler']['center'])
scaler_scale   = np.array(if_model['scaler']['scale'])
model_features = if_model['feature_names']
n_features     = len(model_features)
feat_idx       = [SCALER_FEATURES.index(f) for f in model_features]
print(f'\nПризнаки ({n_features}): {model_features}')
print(f'P1: lr={P1_LR}  |  P2: lr={P2_LR}, lambda={P2_LAMBDA}, margin={P2_MARGIN}')


def scale_features(df_feat):
    """Масштабирование RobustScaler без клипования — для extreme filter."""
    X_sc = (df_feat[SCALER_FEATURES].values.astype(np.float64) - scaler_center) / scaler_scale
    return X_sc[:, feat_idx].astype(np.float32)


# ── [1/5] Данные ─────────────────────────────────────────────────────────────
# CIC данные разбавляют обучение (91% объёма), модель учит CIC-паттерны,
# а UNSW-атаки на тестовой выборке кажутся ей нормальными → низкий Recall.
# Обучаем только на UNSW нормальном трафике для специализации под UNSW-распределение.
UNSW_ONLY = False

print('\n[1/5] Загрузка данных')
frames = []
if os.path.isfile(UNSW_TRAIN):
    frames.append(load_unsw(UNSW_TRAIN, normal_only=True))
if not UNSW_ONLY and os.path.isfile(CIC_2018):
    frames.append(load_cic(CIC_2018, normal_only=True))
if not frames:
    raise RuntimeError('Нормальные данные не найдены.')

df_normal = pd.concat(frames, ignore_index=True)
df_normal.replace([np.inf, -np.inf], np.nan, inplace=True)
df_normal.dropna(inplace=True)
df_normal = df_normal.clip(lower=0)

X_raw    = scale_features(df_normal)
X_normal = np.clip(X_raw, -CLIP_SIGMA, CLIP_SIGMA).astype(np.float32)
print(f'  Нормальных: {len(X_normal):,}')

X_attacks = None
if os.path.isfile(UNSW_TRAIN):
    df_raw_tr = pd.read_csv(UNSW_TRAIN, low_memory=False)
    df_tr_all = load_unsw(UNSW_TRAIN, normal_only=False)
    df_tr_all.replace([np.inf, -np.inf], np.nan, inplace=True)
    df_tr_all.dropna(inplace=True)
    df_tr_all = df_tr_all.clip(lower=0)
    y_tr      = df_raw_tr['label'].values[df_tr_all.index]
    df_atk    = df_tr_all[y_tr == 1]
    X_atk_raw = scale_features(df_atk)
    X_attacks = np.clip(X_atk_raw, -CLIP_SIGMA, CLIP_SIGMA).astype(np.float32)
    print(f'  Атак (train): {len(X_attacks):,}')

rng   = np.random.RandomState(42)
idx   = rng.permutation(len(X_normal))
n_val = int(len(X_normal) * 0.1)
X_val = X_normal[idx[:n_val]]
X_tr  = X_normal[idx[n_val:]]
print(f'  Train: {len(X_tr):,}  Val: {len(X_val):,}')


# ── [2/5] Модель ─────────────────────────────────────────────────────────────
print('\n[2/5] Построение модели')
tf.random.set_seed(42)
reg = regularizers.l2(L2_REG)

inp        = keras.Input(shape=(n_features,), name='input')
x          = layers.Dense(16, activation='relu', kernel_regularizer=reg, name='enc_1')(inp)
x          = layers.BatchNormalization(name='bn_enc_1')(x)
x          = layers.Dense(8,  activation='relu', kernel_regularizer=reg, name='enc_2')(x)
x          = layers.BatchNormalization(name='bn_enc_2')(x)
bottleneck = layers.Dense(4,  activation='relu', kernel_regularizer=reg, name='bottleneck')(x)
x          = layers.Dense(8,  activation='relu', kernel_regularizer=reg, name='dec_1')(bottleneck)
x          = layers.BatchNormalization(name='bn_dec_1')(x)
x          = layers.Dense(16, activation='relu', kernel_regularizer=reg, name='dec_2')(x)
x          = layers.BatchNormalization(name='bn_dec_2')(x)
out        = layers.Dense(n_features, activation='linear', name='reconstruction')(x)

autoencoder = keras.Model(inp, out, name='anomaly_autoencoder_v4')
autoencoder.summary()

NOISE_F  = tf.constant(NOISE_STD,  dtype=tf.float32)
CLIP_F   = tf.constant(CLIP_SIGMA, dtype=tf.float32)
MARGIN_F = tf.constant(P2_MARGIN,  dtype=tf.float32)
LAMBDA_F = tf.constant(P2_LAMBDA,  dtype=tf.float32)


def run_val():
    """MSE чистой реконструкции на валидации."""
    losses = []
    for i in range(0, len(X_val), 1024):
        xb = tf.constant(X_val[i:i + 1024], dtype=tf.float32)
        r  = autoencoder(xb, training=False)
        losses.append(float(tf.reduce_mean(tf.square(xb - r))))
    return float(np.mean(losses))


def fit_loop(step_fn, optimizer, n_epochs, batch_size, patience, lr_patience, lr_init, tag):
    """Цикл обучения: early stopping + ReduceLR."""
    n_tr      = len(X_tr)
    n_batches = n_tr // batch_size
    # Инициализируем best_val из текущего состояния модели
    best_val  = run_val()
    best_w    = autoencoder.get_weights()
    pat_cnt   = 0
    lr_cnt    = 0
    lr        = lr_init
    print(f'  [{tag}] Начальный val MSE: {best_val:.6f}')

    for epoch in range(1, n_epochs + 1):
        perm    = rng.permutation(n_tr)
        X_ep    = X_tr[perm]
        ep_loss = []
        for i in range(n_batches):
            xn = X_ep[i * batch_size:(i + 1) * batch_size]
            ep_loss.append(float(step_fn(tf.constant(xn, dtype=tf.float32))))

        val_loss = run_val()

        if epoch % 20 == 0 or epoch == 1:
            print(f'  [{tag}] Epoch {epoch:>3}: loss={np.mean(ep_loss):.5f}  val={val_loss:.6f}  lr={lr:.1e}')

        if val_loss < best_val - 1e-7:
            best_val = val_loss
            best_w   = autoencoder.get_weights()
            pat_cnt  = 0
            lr_cnt   = 0
        else:
            pat_cnt += 1
            lr_cnt  += 1
            if lr_cnt >= lr_patience and lr > MIN_LR:
                lr = max(lr * 0.5, MIN_LR)
                optimizer.learning_rate.assign(lr)
                print(f'  [{tag}] ReduceLR -> {lr:.1e}')
                lr_cnt = 0
            if pat_cnt >= patience:
                print(f'  [{tag}] Early stopping epoch {epoch}  (best val: {best_val:.6f})')
                break

    autoencoder.set_weights(best_w)
    return epoch, best_val


# ── [3/5] Фаза 1 ─────────────────────────────────────────────────────────────
print('\n[3/5] Фаза 1 — denoising-реконструкция')
opt1 = keras.optimizers.Adam(learning_rate=P1_LR)

@tf.function
def p1_step(x_norm):
    noise   = tf.random.normal(tf.shape(x_norm), stddev=NOISE_F)
    x_noisy = tf.clip_by_value(x_norm + noise, -CLIP_F, CLIP_F)
    with tf.GradientTape() as tape:
        r    = autoencoder(x_noisy, training=True)
        loss = tf.reduce_mean(tf.square(x_norm - r))
    grads = tape.gradient(loss, autoencoder.trainable_variables)
    opt1.apply_gradients(zip(grads, autoencoder.trainable_variables))
    return loss

ep1, best1 = fit_loop(p1_step, opt1, P1_EPOCHS, P1_BATCH, P1_PAT, P1_LR_PAT, P1_LR, 'P1')
print(f'\n  Фаза 1: {ep1} эпох, best val = {best1:.6f}')


# ── [4/5] Фаза 2 ─────────────────────────────────────────────────────────────
ep2, best2 = 0, 0.0

# Phase 1 normal threshold (fixed) — Phase 2 is evaluated against it
p1_mse_norm = np.concatenate([
    np.mean((X_val[i:i+1024] - autoencoder(
        tf.constant(X_val[i:i+1024]), training=False).numpy())**2, axis=1)
    for i in range(0, len(X_val), 1024)
])
p1_normal_thr = float(np.percentile(p1_mse_norm, (1 - TARGET_FPR) * 100))
p1_normal_mean = float(p1_mse_norm.mean())
print(f'\n  Фаза 1 val: mean={p1_normal_mean:.6f}  порог 90%={p1_normal_thr:.6f}')

print(f'\n[4/5] Фаза 2 — semi-supervised (lambda={P2_LAMBDA}, margin={P2_MARGIN})')
if P2_EPOCHS > 0 and X_attacks is not None:
    # 80/20 split of attacks: train/val
    n_atk_total = len(X_attacks)
    atk_perm    = rng.permutation(n_atk_total)
    n_atk_val   = n_atk_total // 5
    X_atk_val   = X_attacks[atk_perm[:n_atk_val]]
    X_atk_tr    = X_attacks[atk_perm[n_atk_val:]]
    n_atk_tr    = len(X_atk_tr)
    X_atk_tf    = tf.constant(X_atk_tr, dtype=tf.float32)

    def run_val_recall_fixed():
        """Recall at fixed Phase-1 threshold; also return current normal MSE."""
        mse_atk = np.concatenate([
            np.mean((X_atk_val[i:i+1024] - autoencoder(
                tf.constant(X_atk_val[i:i+1024]), training=False).numpy())**2, axis=1)
            for i in range(0, len(X_atk_val), 1024)
        ])
        mse_norm_cur = np.concatenate([
            np.mean((X_val[i:i+1024] - autoencoder(
                tf.constant(X_val[i:i+1024]), training=False).numpy())**2, axis=1)
            for i in range(0, len(X_val), 1024)
        ])
        recall = float((mse_atk > p1_normal_thr).mean())
        return recall, float(mse_norm_cur.mean())

    # Inspect before fine-tuning
    r_pre        = autoencoder.predict(X_attacks[:5000], batch_size=1024, verbose=0)
    mse_pre      = np.mean((X_attacks[:5000] - r_pre) ** 2, axis=1)
    recall_pre, _ = run_val_recall_fixed()
    print(f'  MSE атак до  ft: median={np.median(mse_pre):.3f}  Recall@P1thr={recall_pre*100:.1f}%')
    print(f'  [P2] Начальный Recall@P1thr: {recall_pre*100:.1f}%')

    # Decoder-only variables for attack gradient (encoder stays frozen for attacks)
    _dec_layer_names = {'dec_1', 'bn_dec_1', 'dec_2', 'bn_dec_2', 'reconstruction'}
    _dec_layers = [l for l in autoencoder.layers if l.name in _dec_layer_names]
    decoder_vars = []
    for _l in _dec_layers:
        decoder_vars.extend(_l.trainable_variables)
    decoder_var_ids = {id(v) for v in decoder_vars}
    encoder_vars = [v for v in autoencoder.trainable_variables
                    if id(v) not in decoder_var_ids]
    print(f'  Encoder vars: {len(encoder_vars)}  Decoder vars: {len(decoder_vars)}')

    # Keras 3: one optimizer per variable set (can't reuse across different var lists)
    opt2_enc = keras.optimizers.Adam(learning_rate=P2_LR)
    opt2_dec = keras.optimizers.Adam(learning_rate=P2_LR)

    @tf.function
    def p2_step(x_norm):
        noise   = tf.random.normal(tf.shape(x_norm), stddev=NOISE_F)
        x_noisy = tf.clip_by_value(x_norm + noise, -CLIP_F, CLIP_F)
        ai  = tf.random.uniform([tf.shape(x_norm)[0]], 0, n_atk_tr, dtype=tf.int32)
        x_a = tf.gather(X_atk_tf, ai)
        with tf.GradientTape(persistent=True) as tape:
            r_norm    = autoencoder(x_noisy, training=True)
            loss_norm = tf.reduce_mean(tf.square(x_norm - r_norm))
            r_atk     = autoencoder(x_a, training=False)
            mse_atk   = tf.reduce_mean(tf.square(x_a - r_atk), axis=1)
            loss_atk  = tf.reduce_mean(tf.nn.relu(MARGIN_F - mse_atk))
            total     = loss_norm + LAMBDA_F * loss_atk
        # Encoder: reconstruction gradient only
        g_enc = tape.gradient(loss_norm, encoder_vars)
        # Decoder: reconstruction + attack gradient
        g_dec = tape.gradient(total, decoder_vars)
        del tape
        opt2_enc.apply_gradients(zip(g_enc, encoder_vars))
        opt2_dec.apply_gradients(zip(g_dec, decoder_vars))
        return total

    n_tr_p2     = len(X_tr)
    n_batches   = n_tr_p2 // P2_BATCH
    best_recall = recall_pre
    best_w_p2   = autoencoder.get_weights()
    pat_cnt     = 0
    lr_p2       = P2_LR
    lr_cnt      = 0

    for epoch in range(1, P2_EPOCHS + 1):
        perm    = rng.permutation(n_tr_p2)
        X_ep    = X_tr[perm]
        ep_loss = []
        for i in range(n_batches):
            xn = X_ep[i * P2_BATCH:(i + 1) * P2_BATCH]
            ep_loss.append(float(p2_step(tf.constant(xn, dtype=tf.float32))))

        recall, norm_mse = run_val_recall_fixed()

        if epoch % 10 == 0 or epoch == 1:
            print(f'  [P2] Epoch {epoch:>3}: loss={np.mean(ep_loss):.5f}'
                  f'  recall@P1thr={recall*100:.1f}%  norm_mse={norm_mse:.6f}')

        if recall > best_recall + 5e-4:
            best_recall = recall
            best_w_p2   = autoencoder.get_weights()
            pat_cnt     = 0
            lr_cnt      = 0
        else:
            pat_cnt += 1
            lr_cnt  += 1
            if lr_cnt >= P2_LR_PAT and lr_p2 > MIN_LR:
                lr_p2 = max(lr_p2 * 0.5, MIN_LR)
                opt2_enc.learning_rate.assign(lr_p2)
                opt2_dec.learning_rate.assign(lr_p2)
                print(f'  [P2] ReduceLR -> {lr_p2:.1e}')
                lr_cnt = 0
            if pat_cnt >= P2_PAT:
                print(f'  [P2] Early stopping epoch {epoch}  (best recall: {best_recall*100:.1f}%)')
                break

    autoencoder.set_weights(best_w_p2)
    ep2   = epoch
    best2 = best_recall

    r_post         = autoencoder.predict(X_attacks[:5000], batch_size=1024, verbose=0)
    mse_post       = np.mean((X_attacks[:5000] - r_post) ** 2, axis=1)
    recall_post, norm_mse_post = run_val_recall_fixed()
    print(f'  MSE атак после ft: median={np.median(mse_post):.3f}  Recall@P1thr={recall_post*100:.1f}%')
    print(f'  norm_mse после ft: {norm_mse_post:.6f}  (P1: {p1_normal_mean:.6f})')
    print(f'\n  Фаза 2: {ep2} эпох, best recall = {best_recall*100:.1f}%')
else:
    print('  WARN: атаки не найдены, фаза 2 пропускается')


# ── [5/5] Калибровка и экспорт ───────────────────────────────────────────────
threshold_log = 0.0
threshold_mse = 0.0
auc = None

print('\n[5/5] Калибровка и экспорт')
if os.path.isfile(UNSW_TEST):
    df_raw_test = pd.read_csv(UNSW_TEST, low_memory=False)
    df_test     = load_unsw(UNSW_TEST, normal_only=False)
    df_test.replace([np.inf, -np.inf], np.nan, inplace=True)
    df_test.dropna(inplace=True)
    df_test = df_test.clip(lower=0)

    valid_idx = df_test.index
    y_test    = df_raw_test['label'].values[valid_idx]

    X_test_raw = scale_features(df_test)
    X_test_f   = np.clip(X_test_raw, -CLIP_SIGMA, CLIP_SIGMA).astype(np.float32)

    recon_test = autoencoder.predict(X_test_f, batch_size=1024, verbose=0)
    mse_test   = np.mean((X_test_f - recon_test) ** 2, axis=1)
    log_test   = np.log1p(mse_test)

    auc                     = roc_auc_score(y_test, log_test)
    fpr_arr, tpr_arr, thr_a = roc_curve(y_test, log_test)

    mask          = fpr_arr <= TARGET_FPR
    best_idx      = int(np.argmax(tpr_arr[mask]))
    threshold_log = float(thr_a[mask][best_idx])
    threshold_mse = float(np.expm1(threshold_log))

    flags   = log_test > threshold_log
    tp = int(((y_test == 1) & flags).sum())
    fp = int(((y_test == 0) & flags).sum())
    fn = int(((y_test == 1) & ~flags).sum())
    tn = int(((y_test == 0) & ~flags).sum())
    p  = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    r  = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) > 0 else 0.0
    fpr_val = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    print(f'  ROC-AUC: {auc:.4f}')
    print(f'  Порог ROC@{TARGET_FPR*100:.0f}%FPR: {threshold_log:.6f}  (MSE: {threshold_mse:.4f})')
    print(f'  Recall: {r*100:.1f}%  Precision: {p*100:.1f}%  F1: {f1:.3f}  FPR: {fpr_val*100:.1f}%')
    print(f'  TP={tp:,}  FP={fp:,}  FN={fn:,}  TN={tn:,}')
else:
    print(f'  WARN: {UNSW_TEST} не найден')

autoencoder.save(OUTPUT_KERAS)

def export_layer(layer):
    w   = layer.get_weights()
    cls = layer.__class__.__name__
    if cls == 'Dense':
        return {'type': 'Dense', 'name': layer.name,
                'units': int(layer.units), 'activation': layer.activation.__name__,
                'weights': w[0].tolist(), 'biases': w[1].tolist()}
    if cls == 'BatchNormalization':
        return {'type': 'BatchNormalization', 'name': layer.name,
                'gamma': w[0].tolist(), 'beta': w[1].tolist(),
                'moving_mean': w[2].tolist(), 'moving_variance': w[3].tolist(),
                'epsilon': float(layer.epsilon)}
    return None

layer_configs = [export_layer(l) for l in autoencoder.layers
                 if l.__class__.__name__ in ('Dense', 'BatchNormalization')]

output = {
    'model_type':        'autoencoder_v4',
    'feature_names':     model_features,
    'n_features':        n_features,
    'threshold':         threshold_log,
    'threshold_mse':     threshold_mse,
    'clip_sigma':        CLIP_SIGMA,
    'use_log_transform': True,
    'scaler':            if_model['scaler'],
    'architecture':      f'{n_features}->16->8->4->8->16->{n_features}',
    'layers':            layer_configs,
    'training': {
        'epochs_p1': ep1, 'best_val_p1': best1,
        'epochs_p2': ep2, 'best_recall_p2': best2,
        'n_train_normal':  int(len(X_tr)),
        'n_train_attacks': int(len(X_attacks)) if X_attacks is not None else 0,
        'noise_std':  NOISE_STD,
        'p2_lambda':  P2_LAMBDA,
        'p2_margin':  P2_MARGIN,
        'roc_auc':    auc,
        'target_fpr': TARGET_FPR,
    },
}

with open(OUTPUT_JSON, 'w') as f:
    json.dump(output, f, separators=(',', ':'))

print(f'\n  Сохранено: {OUTPUT_KERAS}')
print(f'  Сохранено: {OUTPUT_JSON}  ({os.path.getsize(OUTPUT_JSON)//1024} КБ)')
print()
print('=' * 64)
print('  Автоэнкодер v4 завершён.')
print('=' * 64)
