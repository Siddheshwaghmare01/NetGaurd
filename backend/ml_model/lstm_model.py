# """
# lstm_model.py
# LSTM-based sequential anomaly detection model.
# Trained on sequences of network flow features extracted from Wireshark/pcap data.
# """

# import numpy as np
# import os
# import json
# import joblib
# from pathlib import Path

# import tensorflow as tf
# from tensorflow.keras.models import Sequential, load_model
# from tensorflow.keras.layers import LSTM, Dense, Dropout, BatchNormalization
# from tensorflow.keras.callbacks import EarlyStopping, ModelCheckpoint, ReduceLROnPlateau
# from tensorflow.keras.optimizers import Adam
# from sklearn.preprocessing import StandardScaler
# from sklearn.model_selection import train_test_split

# # ─── Constants ────────────────────────────────────────────────────────────────
# SEQUENCE_LENGTH = 100          # sliding-window size (matches architecture diagram)
# FEATURE_COUNT   = 9            # number of features per packet/flow record
# MODEL_DIR       = Path(__file__).parent / "saved_model"
# MODEL_PATH      = MODEL_DIR / "lstm_anomaly_model.h5"
# SCALER_PATH     = MODEL_DIR / "scaler.pkl"
# META_PATH       = MODEL_DIR / "meta.json"

# MODEL_DIR.mkdir(parents=True, exist_ok=True)

# # Feature names (must stay in this order everywhere)
# FEATURE_NAMES = [
#     "duration",
#     "protocol_type",   # 0=TCP, 1=UDP, 2=ICMP
#     "src_bytes",
#     "dst_bytes",
#     "src_port",
#     "dst_port",
#     "packet_count",
#     "flag_syn",        # binary
#     "flag_fin",        # binary
# ]


# # ─── Model architecture ───────────────────────────────────────────────────────

# def build_lstm_model(sequence_length: int = SEQUENCE_LENGTH,
#                      feature_count:   int = FEATURE_COUNT) -> tf.keras.Model:
#     """
#     Stacked LSTM for binary anomaly classification.
#     Input shape: (sequence_length, feature_count)
#     Output:      sigmoid probability of being an anomaly
#     """
#     model = Sequential([
#         LSTM(128, input_shape=(sequence_length, feature_count),
#              return_sequences=True, name="lstm_1"),
#         BatchNormalization(),
#         Dropout(0.3),

#         LSTM(64, return_sequences=True, name="lstm_2"),
#         BatchNormalization(),
#         Dropout(0.3),

#         LSTM(32, return_sequences=False, name="lstm_3"),
#         BatchNormalization(),
#         Dropout(0.2),

#         Dense(64, activation="relu", name="dense_1"),
#         Dropout(0.2),
#         Dense(32, activation="relu", name="dense_2"),
#         Dense(1,  activation="sigmoid", name="output"),
#     ], name="lstm_anomaly_detector")

#     model.compile(
#         optimizer=Adam(learning_rate=1e-3),
#         loss="binary_crossentropy",
#         metrics=["accuracy",
#                  tf.keras.metrics.AUC(name="auc"),
#                  tf.keras.metrics.Precision(name="precision"),
#                  tf.keras.metrics.Recall(name="recall")],
#     )
#     return model


# # ─── Sequence builder ─────────────────────────────────────────────────────────

# def build_sequences(features: np.ndarray,
#                     labels:   np.ndarray,
#                     window:   int = SEQUENCE_LENGTH):
#     """
#     Slide a window of length `window` over the feature array.
#     The label for each sequence is 1 if ANY packet in the window is an anomaly.
#     """
#     X, y = [], []
#     for i in range(len(features) - window):
#         X.append(features[i : i + window])
#         y.append(int(labels[i : i + window].any()))
#     return np.array(X, dtype=np.float32), np.array(y, dtype=np.float32)


# # ─── Trainer ──────────────────────────────────────────────────────────────────

# def train_model(features: np.ndarray,
#                 labels:   np.ndarray,
#                 epochs:   int = 50,
#                 batch_size: int = 32) -> dict:
#     """
#     Full training pipeline:
#       1. Fit scaler on raw features
#       2. Build sequences with sliding window
#       3. Train / validate LSTM
#       4. Persist model + scaler + metadata
#     Returns a dict with training history metrics.
#     """
#     # 1. Scale
#     scaler = StandardScaler()
#     features_scaled = scaler.fit_transform(features)
#     joblib.dump(scaler, SCALER_PATH)
#     print(f"[train] Scaler saved → {SCALER_PATH}")

#     # 2. Sequences
#     X, y = build_sequences(features_scaled, labels, SEQUENCE_LENGTH)
#     print(f"[train] Sequences: X={X.shape}  y={y.shape}  "
#           f"anomaly_ratio={y.mean():.3f}")

#     X_train, X_val, y_train, y_val = train_test_split(
#         X, y, test_size=0.2, random_state=42, stratify=y
#     )

#     # 3. Build & train
#     model = build_lstm_model(X.shape[1], X.shape[2])
#     model.summary()

#     callbacks = [
#         EarlyStopping(monitor="val_auc", patience=10, restore_best_weights=True,
#                       mode="max"),
#         ModelCheckpoint(str(MODEL_PATH), monitor="val_auc", save_best_only=True,
#                         mode="max", verbose=1),
#         ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=5, min_lr=1e-6),
#     ]

#     history = model.fit(
#         X_train, y_train,
#         validation_data=(X_val, y_val),
#         epochs=epochs,
#         batch_size=batch_size,
#         callbacks=callbacks,
#         class_weight={0: 1.0, 1: max(1.0, (y == 0).sum() / max((y == 1).sum(), 1))},
#     )

#     # 4. Metadata
#     meta = {
#         "sequence_length": SEQUENCE_LENGTH,
#         "feature_count":   X.shape[2],
#         "feature_names":   FEATURE_NAMES,
#         "threshold":       0.5,
#         "val_auc":         float(max(history.history.get("val_auc", [0]))),
#         "val_accuracy":    float(max(history.history.get("val_accuracy", [0]))),
#     }
#     with open(META_PATH, "w") as f:
#         json.dump(meta, f, indent=2)
#     print(f"[train] Metadata saved → {META_PATH}")
#     print(f"[train] Best val_auc = {meta['val_auc']:.4f}")

#     return history.history


# # ─── Inference wrapper ────────────────────────────────────────────────────────

# class LSTMAnomalyDetector:
#     """
#     Thin wrapper for inference only.
#     Keeps a rolling buffer of SEQUENCE_LENGTH feature vectors and
#     scores each new packet/flow against the LSTM.
#     """

#     def __init__(self):
#         if not MODEL_PATH.exists() or not SCALER_PATH.exists():
#             raise FileNotFoundError(
#                 f"Trained model not found at {MODEL_PATH}.\n"
#                 "Run  python backend/ml_model/train_lstm.py  first."
#             )
#         self.model  = load_model(str(MODEL_PATH))
#         self.scaler = joblib.load(SCALER_PATH)

#         with open(META_PATH) as f:
#             self.meta = json.load(f)

#         self.threshold       = self.meta.get("threshold", 0.5)
#         self.sequence_length = self.meta.get("sequence_length", SEQUENCE_LENGTH)
#         self.feature_names   = self.meta.get("feature_names",   FEATURE_NAMES)
#         self._buffer: list   = []          # rolling window of raw feature vectors

#         print(f"[LSTMAnomalyDetector] Model loaded (threshold={self.threshold})")

#     # ------------------------------------------------------------------
#     def _to_feature_vector(self, record: dict) -> np.ndarray:
#         """Convert a feature dict to an ordered numpy array."""
#         return np.array([record.get(k, 0.0) for k in self.feature_names],
#                         dtype=np.float32)

#     # ------------------------------------------------------------------
#     def predict(self, record: dict) -> dict:
#         """
#         Feed one packet/flow record into the rolling buffer and score.

#         Args:
#             record: dict with keys matching FEATURE_NAMES
#                     (missing keys default to 0)

#         Returns:
#             {
#               "is_anomaly":  bool,
#               "probability": float,
#               "severity":    int (1–5),
#               "buffer_fill": int  (how many packets are buffered)
#             }
#         """
#         vec = self._to_feature_vector(record)
#         self._buffer.append(vec)

#         # Keep only the latest window
#         if len(self._buffer) > self.sequence_length:
#             self._buffer.pop(0)

#         # Need a full window to make a reliable prediction
#         if len(self._buffer) < self.sequence_length:
#             return {
#                 "is_anomaly":  False,
#                 "probability": 0.0,
#                 "severity":    0,
#                 "buffer_fill": len(self._buffer),
#             }

#         # Scale & reshape → (1, seq_len, features)
#         window = np.array(self._buffer, dtype=np.float32)
#         window_scaled = self.scaler.transform(window)
#         X = window_scaled.reshape(1, self.sequence_length, len(self.feature_names))

#         prob = float(self.model.predict(X, verbose=0)[0][0])
#         is_anomaly = prob >= self.threshold
#         severity   = self._prob_to_severity(prob) if is_anomaly else 0

#         return {
#             "is_anomaly":  is_anomaly,
#             "probability": prob,
#             "severity":    severity,
#             "buffer_fill": len(self._buffer),
#         }

#     # ------------------------------------------------------------------
#     @staticmethod
#     def _prob_to_severity(prob: float) -> int:
#         """Map [threshold, 1.0] → severity 1–5."""
#         if prob >= 0.95: return 5
#         if prob >= 0.85: return 4
#         if prob >= 0.70: return 3
#         if prob >= 0.55: return 2
#         return 1

#     # ------------------------------------------------------------------
#     def reset_buffer(self):
#         """Clear the rolling window (call between capture sessions)."""
#         self._buffer.clear()

# backend/ml_model/lstm_model.py
"""
lstm_model.py
LSTM-based sequential anomaly detection model.
Trained on sequences of network flow features extracted from Wireshark/pcap data.
"""

import numpy as np
import os
import json
import joblib
from pathlib import Path

import tensorflow as tf
from tensorflow.keras.models import Sequential, load_model
from tensorflow.keras.layers import LSTM, Dense, Dropout, BatchNormalization, Input
from tensorflow.keras.callbacks import EarlyStopping, ModelCheckpoint, ReduceLROnPlateau
from tensorflow.keras.optimizers import Adam
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split

# ─── Constants ────────────────────────────────────────────────────────────────
SEQUENCE_LENGTH = 100          # sliding-window size (matches architecture diagram)
FEATURE_COUNT   = 9            # number of features per packet/flow record
MODEL_DIR       = Path(__file__).parent / "saved_model"
MODEL_PATH      = MODEL_DIR / "lstm_anomaly_model.h5"
SCALER_PATH     = MODEL_DIR / "scaler.pkl"
META_PATH       = MODEL_DIR / "meta.json"

MODEL_DIR.mkdir(parents=True, exist_ok=True)

# Feature names (must stay in this order everywhere)
FEATURE_NAMES = [
    "duration",
    "protocol_type",   # 0=TCP, 1=UDP, 2=ICMP
    "src_bytes",
    "dst_bytes",
    "src_port",
    "dst_port",
    "packet_count",
    "flag_syn",        # binary
    "flag_fin",        # binary
]


# ─── Model architecture ───────────────────────────────────────────────────────

def build_lstm_model(sequence_length: int = SEQUENCE_LENGTH,
                     feature_count:   int = FEATURE_COUNT) -> tf.keras.Model:
    """
    Stacked LSTM for binary anomaly classification.
    Input shape: (sequence_length, feature_count)
    Output:      sigmoid probability of being an anomaly
    """
    model = Sequential([
        Input(shape=(sequence_length, feature_count)),
        LSTM(128, return_sequences=True, name="lstm_1"),
        BatchNormalization(),
        Dropout(0.3),

        LSTM(64, return_sequences=True, name="lstm_2"),
        BatchNormalization(),
        Dropout(0.3),

        LSTM(32, return_sequences=False, name="lstm_3"),
        BatchNormalization(),
        Dropout(0.2),

        Dense(64, activation="relu", name="dense_1"),
        Dropout(0.2),
        Dense(32, activation="relu", name="dense_2"),
        Dense(1,  activation="sigmoid", name="output"),
    ], name="lstm_anomaly_detector")

    model.compile(
        optimizer=Adam(learning_rate=1e-3),
        loss="binary_crossentropy",
        metrics=["accuracy",
                 tf.keras.metrics.AUC(name="auc"),
                 tf.keras.metrics.Precision(name="precision"),
                 tf.keras.metrics.Recall(name="recall")],
    )
    return model


# ─── Sequence builder ─────────────────────────────────────────────────────────

def build_sequences(features: np.ndarray,
                    labels:   np.ndarray,
                    window:   int = SEQUENCE_LENGTH):
    """
    Slide a window of length `window` over the feature array.
    The label for each sequence is 1 if ANY packet in the window is an anomaly.
    """
    X, y = [], []
    for i in range(len(features) - window):
        X.append(features[i : i + window])
        y.append(int(labels[i : i + window].any()))
    
    if len(X) == 0:
        raise ValueError(f"Not enough data for sequences. Need at least {window} samples, got {len(features)}")
    
    return np.array(X, dtype=np.float32), np.array(y, dtype=np.float32)


# ─── Trainer ──────────────────────────────────────────────────────────────────

def train_model(features: np.ndarray,
                labels:   np.ndarray,
                normal_features: np.ndarray = None,
                epochs:   int = 50,
                batch_size: int = 32) -> dict:
    """
    Full training pipeline:
      1. Fit scaler on NORMAL traffic only (critical!)
      2. Scale ALL data using that scaler
      3. Build sequences with sliding window
      4. Train / validate LSTM
      5. Persist model + scaler + metadata
    Returns a dict with training history metrics.
    """
    # 1. Fit scaler on NORMAL traffic only - THIS IS CRITICAL
    if normal_features is None:
        # If no normal features provided, use features where label=0
        normal_features = features[labels == 0]
        print(f"[train] Using {len(normal_features)} normal samples for scaler fitting")
    
    if len(normal_features) < 100:
        print(f"[train] WARNING: Only {len(normal_features)} normal samples available for scaler")
    
    scaler = StandardScaler()
    scaler.fit(normal_features)  # Fit ONLY on normal traffic
    joblib.dump(scaler, SCALER_PATH)
    print(f"[train] Scaler fitted on {len(normal_features)} normal samples → {SCALER_PATH}")
    
    # 2. Scale ALL features using the normal-fitted scaler
    features_scaled = scaler.transform(features)
    
    # 3. Sequences
    X, y = build_sequences(features_scaled, labels, SEQUENCE_LENGTH)
    print(f"[train] Sequences: X={X.shape}  y={y.shape}  "
          f"anomaly_ratio={y.mean():.3f}")
    
    if len(np.unique(y)) < 2:
        raise ValueError(f"Need both normal and anomaly sequences. Got y={np.unique(y)}")
    
    X_train, X_val, y_train, y_val = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Compute class weights
    neg = np.sum(y_train == 0)
    pos = np.sum(y_train == 1)
    class_weight = {0: 1.0, 1: max(1.0, neg / max(pos, 1))}
    print(f"[train] Class weights: {class_weight}")

    # 4. Build & train
    model = build_lstm_model(X.shape[1], X.shape[2])
    model.summary()

    callbacks = [
        EarlyStopping(monitor="val_loss", patience=10, restore_best_weights=True,
                      mode="min"),
        ModelCheckpoint(str(MODEL_PATH), monitor="val_loss", save_best_only=True,
                        mode="min", verbose=1),
        ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=5, min_lr=1e-6),
    ]

    history = model.fit(
        X_train, y_train,
        validation_data=(X_val, y_val),
        epochs=epochs,
        batch_size=batch_size,
        callbacks=callbacks,
        class_weight=class_weight,
    )

    # Load best model
    best_model = load_model(str(MODEL_PATH))
    
    # 5. Evaluate on validation to get final metrics
    val_loss, val_acc, val_auc, val_prec, val_rec = best_model.evaluate(X_val, y_val, verbose=0)
    
    # 6. Metadata
    meta = {
        "sequence_length": SEQUENCE_LENGTH,
        "feature_count":   X.shape[2],
        "feature_names":   FEATURE_NAMES,
        "threshold":       0.5,  # Will be updated by auto-calibration
        "val_auc":         float(val_auc),
        "val_accuracy":    float(val_acc),
        "val_precision":   float(val_prec),
        "val_recall":      float(val_rec),
    }
    with open(META_PATH, "w") as f:
        json.dump(meta, f, indent=2)
    print(f"[train] Metadata saved → {META_PATH}")
    print(f"[train] Best val_auc = {meta['val_auc']:.4f}")
    print(f"[train] Best val_accuracy = {meta['val_accuracy']:.4f}")

    return history.history


# ─── Inference wrapper ────────────────────────────────────────────────────────

class LSTMAnomalyDetector:
    """
    Thin wrapper for inference only.
    Keeps a rolling buffer of SEQUENCE_LENGTH feature vectors and
    scores each new packet/flow against the LSTM.
    """

    def __init__(self):
        if not MODEL_PATH.exists() or not SCALER_PATH.exists():
            raise FileNotFoundError(
                f"Trained model not found at {MODEL_PATH}.\n"
                "Run  python backend/ml_model/train_lstm.py  first."
            )
        self.model  = load_model(str(MODEL_PATH))
        self.scaler = joblib.load(SCALER_PATH)

        with open(META_PATH) as f:
            self.meta = json.load(f)

        self.threshold       = self.meta.get("threshold", 0.5)
        self.sequence_length = self.meta.get("sequence_length", SEQUENCE_LENGTH)
        self.feature_names   = self.meta.get("feature_names",   FEATURE_NAMES)
        self._buffer: list   = []          # rolling window of raw feature vectors

        print(f"[LSTMAnomalyDetector] Model loaded (threshold={self.threshold})")

    # ------------------------------------------------------------------
    def _to_feature_vector(self, record: dict) -> np.ndarray:
        """Convert a feature dict to an ordered numpy array."""
        return np.array([record.get(k, 0.0) for k in self.feature_names],
                        dtype=np.float32)

    # ------------------------------------------------------------------
    def predict(self, record: dict) -> dict:
        """
        Feed one packet/flow record into the rolling buffer and score.

        Args:
            record: dict with keys matching FEATURE_NAMES
                    (missing keys default to 0)

        Returns:
            {
              "is_anomaly":  bool,
              "probability": float,
              "severity":    int (1–5),
              "buffer_fill": int  (how many packets are buffered)
            }
        """
        vec = self._to_feature_vector(record)
        self._buffer.append(vec)

        # Keep only the latest window
        if len(self._buffer) > self.sequence_length:
            self._buffer.pop(0)

        # Need a full window to make a reliable prediction
        if len(self._buffer) < self.sequence_length:
            return {
                "is_anomaly":  False,
                "probability": 0.0,
                "severity":    0,
                "buffer_fill": len(self._buffer),
            }

        # Scale & reshape → (1, seq_len, features)
        window = np.array(self._buffer, dtype=np.float32)
        
        # Handle potential NaN/Inf values
        window = np.nan_to_num(window, nan=0.0, posinf=0.0, neginf=0.0)
        
        window_scaled = self.scaler.transform(window)
        X = window_scaled.reshape(1, self.sequence_length, len(self.feature_names))

        prob = float(self.model.predict(X, verbose=0)[0][0])
        is_anomaly = prob >= self.threshold
        severity   = self._prob_to_severity(prob) if is_anomaly else 0

        return {
            "is_anomaly":  is_anomaly,
            "probability": prob,
            "severity":    severity,
            "buffer_fill": len(self._buffer),
        }

    # ------------------------------------------------------------------
    @staticmethod
    def _prob_to_severity(prob: float) -> int:
        """Map [threshold, 1.0] → severity 1–5."""
        if prob >= 0.95: return 5
        if prob >= 0.85: return 4
        if prob >= 0.70: return 3
        if prob >= 0.55: return 2
        return 1

    # ------------------------------------------------------------------
    def reset_buffer(self):
        """Clear the rolling window (call between capture sessions)."""
        self._buffer.clear()
    
    # ------------------------------------------------------------------
    def calibrate_threshold(self, normal_features: np.ndarray, percentile: float = 99) -> float:
        """
        Calibrate threshold based on normal traffic scores.
        Returns the calibrated threshold.
        """
        if len(normal_features) < self.sequence_length:
            print(f"[calibrate] Need at least {self.sequence_length} normal samples, got {len(normal_features)}")
            return self.threshold
        
        scores = []
        buffer = []
        
        for i in range(len(normal_features)):
            vec = normal_features[i]
            buffer.append(vec)
            
            if len(buffer) > self.sequence_length:
                buffer.pop(0)
            
            if len(buffer) == self.sequence_length:
                window = np.array(buffer, dtype=np.float32)
                window = np.nan_to_num(window, nan=0.0, posinf=0.0, neginf=0.0)
                window_scaled = self.scaler.transform(window)
                X = window_scaled.reshape(1, self.sequence_length, len(self.feature_names))
                prob = float(self.model.predict(X, verbose=0)[0][0])
                scores.append(prob)
        
        if scores:
            threshold = float(np.percentile(scores, percentile))
            # Clamp between reasonable values
            threshold = np.clip(threshold, 0.55, 0.97)
            self.threshold = threshold
            
            # Update metadata
            self.meta["threshold"] = threshold
            with open(META_PATH, "w") as f:
                json.dump(self.meta, f, indent=2)
            
            print(f"[calibrate] Scores: mean={np.mean(scores):.4f}, "
                  f"std={np.std(scores):.4f}, p99={threshold:.4f}")
            return threshold
        
        return self.threshold
