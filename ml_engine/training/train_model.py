"""Training pipeline for SentinelAI text classification models."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Optional, Tuple

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from ml_engine.evaluation.evaluate_model import evaluate_model, print_evaluation_report
from ml_engine.preprocessing.text_preprocessor import preprocess_email

MODELS_DIR = os.path.join(PROJECT_ROOT, "ml_engine", "models")
DATASETS_DIR = os.path.join(PROJECT_ROOT, "ml_engine", "datasets")


def load_dataset(filepath: str) -> pd.DataFrame:
    """Load a dataset from CSV or TSV format.

    Expects columns:
    - 'text' or 'message' or 'v2': message body
    - 'label' or 'v1': classification label ('ham'/'legitimate', 'spam', 'phishing')
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Dataset file not found: {filepath}")

    # Detect delimiter
    try:
        df = pd.read_csv(filepath, encoding="utf-8")
    except UnicodeDecodeError:
        df = pd.read_csv(filepath, encoding="latin-1")

    # Handle standard UCI SMS Spam Collection format
    if "v1" in df.columns and "v2" in df.columns:
        df = df[["v1", "v2"]].rename(columns={"v1": "label", "v2": "text"})
    elif "message" in df.columns and "label" in df.columns:
        df = df.rename(columns={"message": "text"})

    if "text" not in df.columns or "label" not in df.columns:
        raise ValueError(f"Dataset must contain 'text' and 'label' columns. Found: {list(df.columns)}")

    # Clean missing entries
    df = df.dropna(subset=["text", "label"])
    df["label"] = df["label"].astype(str).str.strip().str.lower()
    # Normalize ham -> legitimate
    df["label"] = df["label"].replace({"ham": "legitimate"})

    return df


def build_pipeline(classifier_type: str = "logistic_regression") -> Pipeline:
    """Construct an NLP classification pipeline with TF-IDF vectorization."""
    vectorizer = TfidfVectorizer(
        max_features=5000,
        ngram_range=(1, 2),
        sublinear_tf=True,
    )

    if classifier_type == "random_forest":
        clf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    else:
        clf = LogisticRegression(max_iter=1000, random_state=42, class_weight="balanced")

    return Pipeline([
        ("tfidf", vectorizer),
        ("classifier", clf),
    ])


def train_and_evaluate(
    dataset_path: str,
    classifier_type: str = "logistic_regression",
    test_size: float = 0.2,
    output_filename: str = "email_classifier.joblib",
) -> Tuple[Pipeline, dict]:
    """Train pipeline on dataset, compute honest evaluation metrics, and save serialized model."""
    print(f"[*] Loading dataset from: {dataset_path}")
    df = load_dataset(dataset_path)
    print(f"[*] Loaded {len(df)} samples across classes: {df['label'].value_counts().to_dict()}")

    print("[*] Preprocessing text features...")
    df["clean_text"] = df["text"].astype(str).apply(preprocess_email)

    X_train, X_test, y_train, y_test = train_test_split(
        df["clean_text"],
        df["label"],
        test_size=test_size,
        random_state=42,
        stratify=df["label"],
    )

    print(f"[*] Training {classifier_type} pipeline on {len(X_train)} samples...")
    pipeline = build_pipeline(classifier_type)
    pipeline.fit(X_train, y_train)

    print("[*] Evaluating on held-out test set of size:", len(X_test))
    metrics = evaluate_model(pipeline, X_test, y_test)
    print_evaluation_report(metrics)

    os.makedirs(MODELS_DIR, exist_ok=True)
    out_path = os.path.join(MODELS_DIR, output_filename)
    joblib.dump(pipeline, out_path)
    print(f"[+] Trained model saved to: {out_path}")

    return pipeline, metrics


def main():
    parser = argparse.ArgumentParser(description="Train SentinelAI Email Classifier")
    parser.add_argument("--dataset", type=str, default="", help="Path to CSV dataset")
    parser.add_argument("--classifier", type=str, default="logistic_regression", choices=["logistic_regression", "random_forest"])
    parser.add_argument("--output", type=str, default="email_classifier.joblib", help="Output model filename")

    args = parser.parse_args()

    dataset_path = args.dataset
    if not dataset_path:
        # Check standard location
        candidate = os.path.join(DATASETS_DIR, "spam_dataset.csv")
        if os.path.exists(candidate):
            dataset_path = candidate
        else:
            print("[!] No dataset file found at:", candidate)
            print("Please download a labeled dataset (e.g. UCI SMS Spam Collection or Nazario Phishing Corpus)")
            print(f"and place it at: {candidate} with columns 'text' and 'label'.")
            sys.exit(1)

    train_and_evaluate(dataset_path, classifier_type=args.classifier, output_filename=args.output)


if __name__ == "__main__":
    main()
