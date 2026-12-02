"""
1D Convolutional Neural Network (CNN) Training Script for URL Phishing Classification.

Architecture:
    Input (200,) -> Embedding(vocab_size, 64)
        -> Parallel Multi-Scale Conv1D branches (kernel_size = 3, 5, 7)
           each with Conv1D -> MaxPooling1D -> Conv1D -> GlobalMaxPooling1D
        -> Concatenate -> Dropout(0.35) -> Dense(96, relu) -> Dropout(0.25)
        -> Dense(3, softmax)  [0: safe, 1: suspicious, 2: phishing]

Usage:
    # Train on a public Kaggle / PhishTank CSV dataset:
    python train_cnn.py --dataset path/to/phishing_urls.csv --epochs 12

    # Quick-start training with built-in balanced synthetic corpus (for immediate testing):
    python train_cnn.py --generate-sample-data --epochs 8
"""

from __future__ import annotations

import argparse
import random
from pathlib import Path
from typing import Tuple

import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.utils.class_weight import compute_class_weight
from tensorflow.keras import Model, callbacks, layers, optimizers

from preprocess import (
    MAX_URL_LENGTH,
    build_char_vocab,
    encode_urls_batch,
    save_vocab,
)

LABEL_NAME_TO_ID = {
    "safe": 0,
    "benign": 0,
    "legitimate": 0,
    "good": 0,
    "0": 0,
    "suspicious": 1,
    "defacement": 1,
    "malware": 1,
    "1": 1,
    "phishing": 2,
    "bad": 2,
    "malicious": 2,
    "2": 2,
}


def build_1d_cnn_model(
    vocab_size: int,
    max_length: int = MAX_URL_LENGTH,
    embedding_dim: int = 64,
    num_classes: int = 3,
) -> Model:
    """
    Build a character-level multi-scale 1D CNN model.
    Captures short character n-grams (k=3), token-level prefixes/TLDs (k=5),
    and longer structural obfuscation patterns (k=7).
    """
    inputs = layers.Input(shape=(max_length,), dtype="int32", name="url_char_ids")
    x = layers.Embedding(
        input_dim=vocab_size,
        output_dim=embedding_dim,
        input_length=max_length,
        name="char_embedding",
    )(inputs)
    x = layers.SpatialDropout1D(0.15, name="spatial_dropout")(x)

    conv_branches = []
    for kernel_size in (3, 5, 7):
        branch = layers.Conv1D(
            filters=96,
            kernel_size=kernel_size,
            padding="same",
            activation="relu",
            name=f"conv1d_k{kernel_size}_a",
        )(x)
        branch = layers.MaxPooling1D(pool_size=2, name=f"maxpool_k{kernel_size}")(branch)
        branch = layers.Conv1D(
            filters=64,
            kernel_size=kernel_size,
            padding="same",
            activation="relu",
            name=f"conv1d_k{kernel_size}_b",
        )(branch)
        branch = layers.GlobalMaxPooling1D(name=f"global_maxpool_k{kernel_size}")(branch)
        conv_branches.append(branch)

    merged = layers.Concatenate(name="concat_multiscale")(conv_branches)
    merged = layers.Dropout(0.35, name="dropout_head_1")(merged)
    merged = layers.Dense(96, activation="relu", name="dense_features")(merged)
    merged = layers.Dropout(0.25, name="dropout_head_2")(merged)
    outputs = layers.Dense(num_classes, activation="softmax", name="threat_probabilities")(merged)

    model = Model(inputs=inputs, outputs=outputs, name="PhishGuard_1D_CNN")
    model.compile(
        optimizer=optimizers.Adam(learning_rate=1e-3),
        loss="sparse_categorical_crossentropy",
        metrics=["accuracy"],
    )
    return model


def generate_synthetic_corpus(samples_per_class: int = 1200, seed: int = 42) -> pd.DataFrame:
    """
    Generate a diverse, realistic URL corpus across Safe, Suspicious, and Phishing classes
    when no external Kaggle/PhishTank CSV is supplied yet.
    """
    rng = random.Random(seed)

    safe_domains = [
        "google.com", "github.com", "stackoverflow.com", "wikipedia.org",
        "nytimes.com", "microsoft.com", "apple.com", "stripe.com",
        "cloudflare.com", "mozilla.org", "python.org", "fastapi.tiangolo.com",
        "docs.aws.amazon.com", "developer.chrome.com", "arxiv.org",
    ]
    safe_paths = [
        "", "/docs/getting-started", "/blog/2026/release-notes", "/pricing",
        "/account/settings", "/issues/421", "/search?q=neural+networks",
        "/en-us/security/guidance", "/api/v2/status", "/about/team",
    ]

    suspicious_hosts = [
        "cdn-assets-mirror.xyz", "track-click-redir.top", "promo-gift-claim.click",
        "short-url-gateway.link", "app-update-mirror.work", "portal-auth-redir.cam",
        "invoice-viewer-2026.icu", "cloud-storage-share.rest",
    ]
    suspicious_paths = [
        "/redirect?to=https%3A%2F%2Fportal.example.net", "/download/attachment.zip",
        "/auth/token?id=9948271625", "/campaign/utm_source=mail&ref=83920",
        "/view/document_0492184", "/s/83kfa92L",
    ]

    phish_brands = ["paypal", "google", "microsoft", "apple", "chase", "amazon", "docusign"]
    phish_tlds = ["tk", "ml", "xyz", "top", "support", "gq", "cf", "work"]

    rows = []
    for _ in range(samples_per_class):
        # Class 0: Safe
        domain = rng.choice(safe_domains)
        path = rng.choice(safe_paths)
        rows.append({"url": f"https://{domain}{path}", "label": 0})

        # Class 1: Suspicious
        if rng.random() < 0.7:
            host = f"sub{rng.randint(1,99)}.{rng.choice(suspicious_hosts)}"
            path = rng.choice(suspicious_paths)
            scheme = rng.choice(["http", "https"])
            rows.append({"url": f"{scheme}://{host}{path}", "label": 1})
        else:
            ip = f"{rng.randint(11,220)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"
            rows.append({"url": f"http://{ip}:8080/portal/session", "label": 1})

        # Class 2: Phishing
        brand = rng.choice(phish_brands)
        tld = rng.choice(phish_tlds)
        pattern = rng.choice([
            f"http://{brand}-security-verify.account-update.{tld}/signin?session={rng.randint(100000,999999)}",
            f"https://login.{brand}.com.verify-user-{rng.randint(10,99)}.{tld}/oauth/confirm",
            f"http://{rng.randint(10,199)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}/{brand}/webscr/login.php",
            f"https://{brand.replace('o', '0').replace('l', '1')}-support-alert.{tld}/unlock-account/credential",
            f"http://secure-{brand}-billing.com@{rng.choice(suspicious_hosts)}/login",
        ])
        rows.append({"url": pattern, "label": 2})

    df = pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def load_dataset(csv_path: Path, url_col: str, label_col: str) -> Tuple[pd.Series, np.ndarray]:
    """Load and map a CSV dataset (e.g. Kaggle Phishing URLs or PhishTank)."""
    df = pd.read_csv(csv_path)
    if url_col not in df.columns or label_col not in df.columns:
        raise ValueError(
            f"Expected columns '{url_col}' and '{label_col}' in {csv_path}. "
            f"Found: {list(df.columns)}"
        )

    df = df[[url_col, label_col]].dropna().copy()
    mapped_labels = (
        df[label_col]
        .astype(str)
        .str.strip()
        .str.lower()
        .map(LABEL_NAME_TO_ID)
    )
    valid_mask = mapped_labels.notna()
    df = df[valid_mask]
    y = mapped_labels[valid_mask].astype(np.int32).to_numpy()
    return df[url_col].astype(str), y


def main() -> None:
    parser = argparse.ArgumentParser(description="Train 1D CNN URL Phishing Classifier")
    parser.add_argument("--dataset", type=str, default=None, help="Path to CSV dataset")
    parser.add_argument("--url-col", type=str, default="url", help="URL column name")
    parser.add_argument("--label-col", type=str, default="label", help="Label column name")
    parser.add_argument(
        "--generate-sample-data",
        action="store_true",
        help="Generate synthetic balanced dataset if no CSV is provided",
    )
    parser.add_argument("--epochs", type=int, default=12, help="Training epochs")
    parser.add_argument("--batch-size", type=int, default=64, help="Mini-batch size")
    parser.add_argument("--output-dir", type=str, default="artifacts", help="Artifact output dir")
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.dataset:
        print(f"Loading dataset from {args.dataset}...")
        urls, y = load_dataset(Path(args.dataset), args.url_col, args.label_col)
    else:
        print("Generating balanced sample URL corpus (use --dataset for Kaggle/PhishTank CSV)...")
        df = generate_synthetic_corpus(samples_per_class=1500)
        urls, y = df["url"], df["label"].to_numpy(dtype=np.int32)

    vocab = build_char_vocab()
    vocab_path = output_dir / "char_vocab.json"
    save_vocab(vocab, vocab_path, max_length=MAX_URL_LENGTH)
    print(f"Saved character vocabulary ({len(vocab)} tokens) to {vocab_path}")

    X = encode_urls_batch(urls.tolist(), vocab, max_length=MAX_URL_LENGTH)

    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
    )

    classes = np.unique(y_train)
    weights = compute_class_weight(class_weight="balanced", classes=classes, y=y_train)
    class_weight_dict = {int(c): float(w) for c, w in zip(classes, weights)}

    model = build_1d_cnn_model(vocab_size=len(vocab), max_length=MAX_URL_LENGTH)
    model.summary()

    model_path = output_dir / "phishguard_cnn.h5"
    cb_list = [
        callbacks.EarlyStopping(
            monitor="val_loss", patience=3, restore_best_weights=True, verbose=1
        ),
        callbacks.ModelCheckpoint(
            filepath=str(model_path), monitor="val_loss", save_best_only=True, verbose=1
        ),
    ]

    model.fit(
        X_train,
        y_train,
        validation_data=(X_val, y_val),
        epochs=args.epochs,
        batch_size=args.batch_size,
        class_weight=class_weight_dict,
        callbacks=cb_list,
        verbose=1,
    )

    # Ensure final best weights are saved in standard .h5 format
    model.save(str(model_path))
    print(f"\nSaved trained 1D CNN model to {model_path}")

    y_pred_probs = model.predict(X_test, batch_size=args.batch_size, verbose=0)
    y_pred = np.argmax(y_pred_probs, axis=1)

    print("\n--- Test Set Evaluation ---")
    print(
        classification_report(
            y_test,
            y_pred,
            target_names=["safe (0)", "suspicious (1)", "phishing (2)"],
            digits=4,
        )
    )
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))


if __name__ == "__main__":
    tf.random.set_seed(42)
    np.random.seed(42)
    main()
