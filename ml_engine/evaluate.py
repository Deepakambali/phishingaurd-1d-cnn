"""
Evaluation & Benchmark Script for Trained 1D CNN Phishing Classifier.

Supports standard public datasets:
- Kaggle Phishing Site URLs (`URL`, `Label` columns -> good/bad)
- PhishTank verified online CSV (`url`, plus phishing label)
- Custom 3-class CSV (`url`, `label`)

Usage:
    python evaluate.py --model artifacts/phishguard_cnn.h5 --vocab artifacts/char_vocab.json --dataset phishtank_online.csv --dataset-type phishtank
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import List

import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import accuracy_score, classification_report, roc_auc_score

from preprocess import encode_urls_batch, extract_lexical_signals, load_vocab


def load_public_csv(path: Path, dataset_type: str) -> tuple[List[str], np.ndarray]:
    df = pd.read_csv(path)
    if dataset_type == "phishtank":
        urls = df["url"].dropna().astype(str).tolist()
        labels = np.full((len(urls),), 2, dtype=np.int32)
        return urls, labels

    if dataset_type == "kaggle":
        # Kaggle datasets commonly use columns ('URL', 'Label') with 'good'/'bad'
        url_col = "URL" if "URL" in df.columns else "url"
        lbl_col = "Label" if "Label" in df.columns else "label"
        df = df[[url_col, lbl_col]].dropna()
        mapping = {"good": 0, "benign": 0, "legitimate": 0, "bad": 2, "phishing": 2}
        mapped = df[lbl_col].astype(str).str.strip().str.lower().map(mapping)
        df = df[mapped.notna()]
        return df[url_col].astype(str).tolist(), mapped[mapped.notna()].astype(np.int32).to_numpy()

    # Default 3-class dataset
    df = df[["url", "label"]].dropna()
    return df["url"].astype(str).tolist(), df["label"].astype(np.int32).to_numpy()


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate 1D CNN model on public URL datasets")
    parser.add_argument("--model", type=str, default="artifacts/phishguard_cnn.h5")
    parser.add_argument("--vocab", type=str, default="artifacts/char_vocab.json")
    parser.add_argument("--dataset", type=str, default=None)
    parser.add_argument(
        "--dataset-type",
        type=str,
        choices=["3class", "kaggle", "phishtank"],
        default="3class",
    )
    args = parser.parse_args()

    char_to_idx, max_len, label_map = load_vocab(args.vocab)
    model = tf.keras.models.load_model(args.model)

    if args.dataset:
        urls, y_true = load_public_csv(Path(args.dataset), args.dataset_type)
        X = encode_urls_batch(urls, char_to_idx, max_length=max_len)
        probs = model.predict(X, batch_size=128, verbose=0)
        y_pred = np.argmax(probs, axis=1)

        print(f"Evaluated {len(urls)} URLs ({args.dataset_type})")
        print(f"Overall Accuracy: {accuracy_score(y_true, y_pred):.4f}")
        if args.dataset_type != "phishtank":
            print(classification_report(y_true, y_pred, digits=4))
            if len(np.unique(y_true)) == 2:
                phishing_score = probs[:, 1] + probs[:, 2]
                binary_true = (y_true > 0).astype(int)
                print(f"Binary Risk ROC-AUC: {roc_auc_score(binary_true, phishing_score):.4f}")
    else:
        smoke_urls = [
            "https://github.com/fastapi/fastapi",
            "https://accounts.google.com/ServiceLogin",
            "http://promo-gift-claim.click/redirect?to=portal",
            "http://paypal-security-verify.account-update.tk/signin?session=99182",
            "https://login.microsoftonline.com.verify-user-id.xyz/oauth2/confirm",
        ]
        X = encode_urls_batch(smoke_urls, char_to_idx, max_length=max_len)
        probs = model.predict(X, verbose=0)
        print("Smoke Test Predictions:")
        for url, prob_row in zip(smoke_urls, probs):
            pred_idx = int(np.argmax(prob_row))
            print(
                f"  [{label_map[pred_idx].upper():10s} {prob_row[pred_idx]*100:5.1f}%] {url}"
            )
            print(f"      Signals: {'; '.join(extract_lexical_signals(url))}")


if __name__ == "__main__":
    main()
