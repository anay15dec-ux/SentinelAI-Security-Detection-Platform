"""Model evaluation metrics calculation for SentinelAI ML classifiers."""

from __future__ import annotations

from typing import Any, Dict, List, Union

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def evaluate_model(
    model: Any,
    X_test: Union[List[str], np.ndarray],
    y_test: Union[List[str], np.ndarray],
) -> Dict[str, Any]:
    """Calculate comprehensive evaluation metrics on unseen test data.

    Returns:
        Dict containing:
        - accuracy, precision_macro, recall_macro, f1_macro
        - confusion_matrix (as list of lists)
        - labels
        - classification_report
    """
    y_pred = model.predict(X_test)
    labels = sorted(list(set(y_test) | set(y_pred)))

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))
    rec = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))
    f1 = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))

    cm = confusion_matrix(y_test, y_pred, labels=labels).tolist()
    report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)

    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "confusion_matrix": cm,
        "labels": labels,
        "classification_report": report,
    }


def print_evaluation_report(metrics: Dict[str, Any]) -> None:
    """Print a clean human-readable summary of evaluation metrics."""
    print("=" * 50)
    print("      SentinelAI Model Evaluation Summary")
    print("=" * 50)
    print(f"Accuracy:  {metrics['accuracy'] * 100:.2f}%")
    print(f"Precision: {metrics['precision'] * 100:.2f}%")
    print(f"Recall:    {metrics['recall'] * 100:.2f}%")
    print(f"F1 Score:  {metrics['f1_score'] * 100:.2f}%")
    print("-" * 50)
    print("Labels:", metrics.get("labels"))
    print("Confusion Matrix:")
    for row in metrics.get("confusion_matrix", []):
        print("  ", row)
    print("=" * 50)
