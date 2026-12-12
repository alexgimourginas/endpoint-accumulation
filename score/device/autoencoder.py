"""Layer 2 autoencoder, same family as v1: dense, dropout, bottleneck, sigmoid output, MSE."""

import numpy as np
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers


# MODEL ------

def build(input_dim, cfg):
    """Build and compile the autoencoder with layer sizes scaled to input_dim as in v1."""
    h1 = max(cfg["h1_min"], input_dim // cfg["h1_div"])
    h2 = max(cfg["h2_min"], input_dim // cfg["h2_div"])
    inputs = keras.Input(shape=(input_dim,))
    x = layers.Dense(h1, activation="relu")(inputs)
    x = layers.Dropout(cfg["dropout"])(x)
    x = layers.Dense(h2, activation="relu")(x)
    x = layers.Dense(h1, activation="relu")(x)
    outputs = layers.Dense(input_dim, activation="sigmoid")(x)
    model = keras.Model(inputs, outputs)
    model.compile(optimizer="adam", loss="mse")
    return model


def train(x_train, seed, cfg):
    """Train one model on benign train vectors with a fixed seed."""
    keras.utils.set_random_seed(seed)
    model = build(x_train.shape[1], cfg)
    model.fit(x_train, x_train, epochs=cfg["epochs"], batch_size=cfg["batch_size"], shuffle=True, verbose=0)
    return model


# SCORING ------

def errors(model, x):
    """Return the per-row mean squared reconstruction error."""
    recon = model.predict(x, batch_size=4096, verbose=0)
    return np.mean((x - recon) ** 2, axis=1)


def threshold(calibrate_errors, percentile):
    """Return the anomaly threshold from benign calibrate errors."""
    return float(np.percentile(calibrate_errors, percentile))


def points(errs, thr, cap):
    """Return min(RE / threshold x cap, cap) as in v1."""
    return np.minimum(errs / thr * cap, cap)
