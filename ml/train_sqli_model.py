"""
ScanIQ offline SQLi payload classifier training/evaluation pipeline.

Input CSV must contain:
  payload : SQL/payload text
  label   : 1 = SQLi-like/malicious, 0 = benign

This classifies payload strings only. It does NOT prove a live URL is vulnerable.
Use legally obtained, labelled datasets and check their license/provenance.
"""
from __future__ import annotations
import argparse
import json
import os
import sys
from datetime import datetime, timezone

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report
)
import joblib

def load_data(paths):
    frames = []
    for path in paths:
        df = pd.read_csv(path)
        # Normalize common column aliases, but require explicit label/payload fields.
        lower = {c.lower().strip(): c for c in df.columns}
        payload_col = next((lower[c] for c in ("payload", "query", "text", "input", "url") if c in lower), None)
        label_col = next((lower[c] for c in ("label", "class", "target", "is_sqli", "sqli") if c in lower), None)
        if payload_col is None or label_col is None:
            raise ValueError(f"{path}: columns not recognized. Need payload/text and label/class.")
        part = df[[payload_col, label_col]].copy()
        part.columns = ["payload", "label"]
        part["payload"] = part["payload"].astype(str).str.strip()
        def to_label(v):
            s = str(v).strip().lower()
            if s in ("1", "true", "yes", "sqli", "sql injection", "malicious", "attack", "positive"):
                return 1
            if s in ("0", "false", "no", "benign", "normal", "safe", "negative"):
                return 0
            try:
                n = int(float(s))
                if n in (0, 1): return n
            except Exception:
                pass
            raise ValueError(f"Unrecognized label '{v}' in {path}; use 0/1 or benign/attack.")
        part["label"] = part["label"].map(to_label)
        part = part[(part["payload"] != "") & part["payload"].notna()]
        frames.append(part)
    data = pd.concat(frames, ignore_index=True).drop_duplicates()
    if data["label"].nunique() < 2:
        raise ValueError("Dataset must contain both benign (0) and SQLi-like (1) samples.")
    return data

def main():
    ap = argparse.ArgumentParser(description="Train and evaluate ScanIQ SQLi payload ML classifier.")
    ap.add_argument("--csv", nargs="+", required=True, help="One or more labelled CSV dataset files")
    ap.add_argument("--out", default="models/sqli_payload_model.joblib", help="Output model file")
    ap.add_argument("--test-size", type=float, default=0.20)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    data = load_data(args.csv)
    X_train, X_test, y_train, y_test = train_test_split(
        data["payload"], data["label"], test_size=args.test_size,
        random_state=args.seed, stratify=data["label"]
    )
    model = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 5),
                                  min_df=1, max_features=250000,
                                  sublinear_tf=True)),
        ("clf", LogisticRegression(max_iter=1500, class_weight="balanced"))
    ])
    model.fit(X_train, y_train)
    pred = model.predict(X_test)
    report = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "task": "offline SQLi payload-text classification",
        "warning": "This is NOT live web vulnerability detection and does not establish scanner accuracy.",
        "samples_total": int(len(data)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "class_counts": {str(k): int(v) for k, v in data["label"].value_counts().sort_index().items()},
        "accuracy": float(accuracy_score(y_test, pred)),
        "precision": float(precision_score(y_test, pred, zero_division=0)),
        "recall": float(recall_score(y_test, pred, zero_division=0)),
        "f1": float(f1_score(y_test, pred, zero_division=0)),
        "confusion_matrix_labels_0_1": confusion_matrix(y_test, pred, labels=[0,1]).tolist(),
        "classification_report": classification_report(y_test, pred, labels=[0,1],
            target_names=["benign", "SQLi-like"], zero_division=0, output_dict=True)
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    joblib.dump(model, args.out)
    report_path = os.path.splitext(args.out)[0] + "_evaluation.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))
    print(f"\nSaved model: {args.out}")
    print(f"Saved evaluation: {report_path}")
    print("\nReminder: a payload classifier score is not the live scanner's vulnerability-detection accuracy.")

if __name__ == "__main__":
    main()
