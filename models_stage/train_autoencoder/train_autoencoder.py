"""
Обучение автоэнкодера для обнаружения аномалий в сетевом трафике.
Использует ту же схему признаков и scaler, что и isolation_forest.json.
Экспортирует autoencoder.json (веса + метаданные) и autoencoder.keras.
"""
import os, sys, json
import numpy as np
import pandas as pd
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers, regularizers

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'train'))
from train_from_datasets import load_unsw, load_cic, SCALER_FEATURES

CLIP_SIGMA    = 5.0   # обрезка признаков до [-5σ, 5σ] — совпадает с поведением Android
L2_REG        = 1e-4  # L2-регуляризация Dense-слоёв против переобучения
CONTAMINATION = 0.05  # ожидаемая доля аномалий (задаёт процентиль порога)

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
TRAIN_DIR   = os.path.join(os.path.dirname(BASE_DIR), 'train')
PROJECT_DIR = os.path.dirname(os.path.dirname(BASE_DIR))

IF_JSON      = os.path.join(TRAIN_DIR,  'isolation_forest.json')
OUTPUT_JSON  = os.path.join(BASE_DIR,   'autoencoder.json')
OUTPUT_KERAS = os.path.join(BASE_DIR,   'autoencoder.keras')

UNSW_TRAIN = os.path.join(PROJECT_DIR, 'PCAP_train', 'UNSW_NB15_training-set.csv')
CIC_2018   = os.path.join(PROJECT_DIR, 'PCAP_test',  '02-14-2018.csv')

print('=' * 64)
print('  Обучение автоэнкодера v2  (clip + log1p + L2 reg)')
print('=' * 64)

with open(IF_JSON) as f:
    if_model = json.load(f)

scaler_center  = np.array(if_model['scaler']['center'])
scaler_scale   = np.array(if_model['scaler']['scale'])
model_features = if_model['feature_names']
n_features     = len(model_features)
print(f'\nПризнаки модели ({n_features}): {model_features}')
print(f'Clip sigma: {CLIP_SIGMA}  |  L2 reg: {L2_REG}  |  contamination: {CONTAMINATION}')

print('\n[1/4] Загрузка наборов данных')
frames = []
if os.path.isfile(UNSW_TRAIN):
    frames.append(load_unsw(UNSW_TRAIN, normal_only=True))
else:
    print(f'  WARN: {UNSW_TRAIN} не найден, пропускаем')

if os.path.isfile(CIC_2018):
    frames.append(load_cic(CIC_2018, normal_only=True))
else:
    print(f'  WARN: {CIC_2018} не найден, пропускаем')

if not frames:
    raise RuntimeError('Наборы данных не найдены.')

df = pd.concat(frames, ignore_index=True)
df.replace([np.inf, -np.inf], np.nan, inplace=True)
before = len(df)
df.dropna(inplace=True)
df = df.clip(lower=0)
print(f'  После очистки NaN: {len(df):,}  (удалено {before - len(df)})')

print('\n[2/4] Масштабирование, обрезка и отбор признаков')
X_scaled = (df[SCALER_FEATURES].values.astype(np.float64) - scaler_center) / scaler_scale
df_sc    = pd.DataFrame(X_scaled, columns=SCALER_FEATURES)

X_pre = df_sc[model_features].values.astype(np.float32)

# Удаляем строки, где после масштабирования признак выходит за 2*CLIP_SIGMA.
# Такие выбросы в нормальных данных сильно завышают ошибку реконструкции
# и смещают порог аномалии в сторону ложных срабатываний.
extreme_mask = np.any(np.abs(X_pre) > CLIP_SIGMA * 2, axis=1)
n_extreme    = extreme_mask.sum()
X_pre        = X_pre[~extreme_mask]
print(f'  Удалено {n_extreme:,} экстремальных строк (>{CLIP_SIGMA*2} σ)')

# Обрезка до CLIP_SIGMA — то же самое выполняется при инференсе на Android
X = np.clip(X_pre, -CLIP_SIGMA, CLIP_SIGMA).astype(np.float32)
print(f'  Форма обучающей выборки: {X.shape}')
print(f'  Диапазон признаков: [{X.min():.2f}, {X.max():.2f}]')

print('\n[3/4] Построение и обучение автоэнкодера')
tf.random.set_seed(42)

reg = regularizers.l2(L2_REG)

inp = keras.Input(shape=(n_features,), name='input')

x = layers.Dense(16, activation='relu', kernel_regularizer=reg, name='enc_1')(inp)
x = layers.BatchNormalization(name='bn_enc_1')(x)
x = layers.Dense(8,  activation='relu', kernel_regularizer=reg, name='enc_2')(x)
x = layers.BatchNormalization(name='bn_enc_2')(x)
bottleneck = layers.Dense(4, activation='relu', kernel_regularizer=reg, name='bottleneck')(x)

x = layers.Dense(8,  activation='relu', kernel_regularizer=reg, name='dec_1')(bottleneck)
x = layers.BatchNormalization(name='bn_dec_1')(x)
x = layers.Dense(16, activation='relu', kernel_regularizer=reg, name='dec_2')(x)
x = layers.BatchNormalization(name='bn_dec_2')(x)
out = layers.Dense(n_features, activation='linear', name='reconstruction')(x)

autoencoder = keras.Model(inp, out, name='anomaly_autoencoder_v2')
autoencoder.compile(
    optimizer=keras.optimizers.Adam(learning_rate=1e-3),
    loss='mse',
)
autoencoder.summary()

callbacks = [
    keras.callbacks.EarlyStopping(
        monitor='val_loss', patience=15, restore_best_weights=True, verbose=1),
    keras.callbacks.ReduceLROnPlateau(
        monitor='val_loss', factor=0.5, patience=7, min_lr=1e-5, verbose=1),
]

history = autoencoder.fit(
    X, X,
    epochs=150,
    batch_size=512,
    validation_split=0.1,
    callbacks=callbacks,
    verbose=1,
)

epochs_trained = len(history.history['loss'])
final_val_loss = float(history.history['val_loss'][-1])
best_val_loss  = float(min(history.history['val_loss']))
print(f'\n  Эпох обучено: {epochs_trained}  (лучший val MSE: {best_val_loss:.6f})')

recon      = autoencoder.predict(X, batch_size=1024, verbose=0)
mse_errors = np.mean((X - recon) ** 2, axis=1)
log_errors = np.log1p(mse_errors)

threshold_pct = int((1 - CONTAMINATION) * 100)
threshold_log = float(np.percentile(log_errors, threshold_pct))
threshold_mse = float(np.percentile(mse_errors, threshold_pct))

print(f'\n  MSE:         [{mse_errors.min():.4f}, {mse_errors.max():.4f}]')
print(f'  log1p(MSE):  [{log_errors.min():.4f}, {log_errors.max():.4f}]')
print(f'  Порог log1p ({threshold_pct}-й процентиль): {threshold_log:.6f}')
print(f'  Порог MSE   ({threshold_pct}-й процентиль): {threshold_mse:.4f}')
print(f'  Аномалий в обучении: {(log_errors > threshold_log).sum():,} ({(log_errors > threshold_log).mean()*100:.1f}%)')

print('\n[4/4] Экспорт')

autoencoder.save(OUTPUT_KERAS)
print(f'  Сохранено: {OUTPUT_KERAS}')

def export_layer(layer):
    weights = layer.get_weights()
    cls = layer.__class__.__name__
    if cls == 'Dense':
        return {
            'type':       'Dense',
            'name':       layer.name,
            'units':      int(layer.units),
            'activation': layer.activation.__name__,
            'weights':    weights[0].tolist(),
            'biases':     weights[1].tolist(),
        }
    if cls == 'BatchNormalization':
        return {
            'type':             'BatchNormalization',
            'name':             layer.name,
            'gamma':            weights[0].tolist(),
            'beta':             weights[1].tolist(),
            'moving_mean':      weights[2].tolist(),
            'moving_variance':  weights[3].tolist(),
            'epsilon':          float(layer.epsilon),
        }
    return None

layer_configs = [export_layer(l) for l in autoencoder.layers
                 if l.__class__.__name__ in ('Dense', 'BatchNormalization')]

output = {
    'model_type':        'autoencoder_v2',
    'feature_names':     model_features,
    'n_features':        n_features,
    'threshold':         threshold_log,   # порог по log1p(MSE)
    'threshold_mse':     threshold_mse,   # порог по сырому MSE (для справки)
    'clip_sigma':        CLIP_SIGMA,      # обрезка признаков перед инференсом
    'use_log_transform': True,            # скор = log1p(MSE)
    'scaler':            if_model['scaler'],  # общий RobustScaler с IF
    'architecture':      '22->16->8->4->8->16->22',
    'layers':            layer_configs,
    'training': {
        'epochs_trained':    epochs_trained,
        'best_val_mse':      best_val_loss,
        'n_train_samples':   int(len(X)),
        'clip_sigma':        CLIP_SIGMA,
        'l2_regularization': L2_REG,
    },
}

with open(OUTPUT_JSON, 'w') as f:
    json.dump(output, f, separators=(',', ':'))
print(f'  Сохранено: {OUTPUT_JSON}')

size_kb = os.path.getsize(OUTPUT_JSON) / 1024
print(f'  Размер JSON: {size_kb:.1f} КБ')
print()
print('=' * 64)
print('  Обучение автоэнкодера v2 завершено.')
print('=' * 64)
