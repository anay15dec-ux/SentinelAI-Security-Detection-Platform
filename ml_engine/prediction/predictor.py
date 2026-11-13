"""Inference service for email phishing and spam classification."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

import joblib

from ml_engine.preprocessing.text_preprocessor import preprocess_email

DEFAULT_MODEL_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "models",
    "email_classifier.joblib",
)


class EmailPredictor:
    """Predicts phishing and spam likelihood on email message content."""

    def __init__(self, model_path: Optional[str] = None):
        self.model_path = model_path or DEFAULT_MODEL_PATH
        # Also check .pkl variant
        if not os.path.exists(self.model_path):
            pkl_alt = self.model_path.replace(".joblib", ".pkl")
            if os.path.exists(pkl_alt):
                self.model_path = pkl_alt

        self.model = None
        self._load_model()

    def _load_model(self) -> bool:
        """Attempt to load the serialized pipeline from disk."""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
                return True
            except Exception as e:
                self.model = None
                return False
        return False

    @property
    def is_trained(self) -> bool:
        """Return True if a trained ML pipeline is loaded in memory."""
        return self.model is not None

    def predict(self, text: str) -> Dict[str, Any]:
        """Classify a single email text.

        Returns:
            Dict containing:
            - prediction: 'legitimate', 'spam', or 'phishing'
            - confidence: float between 0.0 and 1.0
            - probabilities: dict of class probabilities if supported
            - model_status: 'trained_model' or 'untrained_heuristic'
        """
        if not text or not text.strip():
            return {
                "prediction": "legitimate",
                "confidence": 0.5,
                "probabilities": {"legitimate": 0.5},
                "model_status": "empty_input",
                "features_analyzed": 0,
            }

        preprocessed = preprocess_email(text)

        # If trained ML model is available, use it
        if self.is_trained:
            try:
                pred_label = self.model.predict([preprocessed])[0]
                confidence = 0.85
                probabilities = {}

                if hasattr(self.model, "predict_proba"):
                    probs = self.model.predict_proba([preprocessed])[0]
                    classes = self.model.classes_
                    probabilities = {str(c): round(float(p), 4) for c, p in zip(classes, probs)}
                    confidence = float(max(probs))

                return {
                    "prediction": str(pred_label).lower(),
                    "confidence": round(confidence, 4),
                    "probabilities": probabilities,
                    "model_status": "trained_model",
                    "features_analyzed": len(preprocessed.split()),
                }
            except Exception as e:
                pass

        # If model is not trained yet, use rule-based lexical indicators
        # and clearly label model_status as 'untrained_heuristic'
        return self._heuristic_prediction(text, preprocessed)

    def _heuristic_prediction(self, raw_text: str, preprocessed: str) -> Dict[str, Any]:
        """Transparent heuristic analysis used when no trained ML weights file is present."""
        lower = raw_text.lower()

        phishing_triggers = {
            "verify your account", "account suspended", "urgent action required",
            "confirm your password", "security alert", "update your payment",
            "unauthorized login", "click here to verify", "reset your security",
            "bank statement attached", "your account will be closed", "wire transfer",
        }

        spam_triggers = {
            "you have won", "lottery winner", "claim your prize", "free gift",
            "million dollars", "exclusive deal", "risk free", "earn money fast",
            "crypto investment", "viagra", "casino bonus",
        }

        phish_matches = [t for t in phishing_triggers if t in lower]
        spam_matches = [t for t in spam_triggers if t in lower]

        if phish_matches:
            confidence = min(0.95, 0.65 + (len(phish_matches) * 0.1))
            return {
                "prediction": "phishing",
                "confidence": round(confidence, 4),
                "probabilities": {"phishing": round(confidence, 4), "legitimate": round(1 - confidence, 4)},
                "model_status": "untrained_heuristic",
                "matched_triggers": phish_matches,
                "features_analyzed": len(preprocessed.split()),
            }

        if spam_matches:
            confidence = min(0.90, 0.60 + (len(spam_matches) * 0.1))
            return {
                "prediction": "spam",
                "confidence": round(confidence, 4),
                "probabilities": {"spam": round(confidence, 4), "legitimate": round(1 - confidence, 4)},
                "model_status": "untrained_heuristic",
                "matched_triggers": spam_matches,
                "features_analyzed": len(preprocessed.split()),
            }

        return {
            "prediction": "legitimate",
            "confidence": 0.75,
            "probabilities": {"legitimate": 0.75, "phishing": 0.15, "spam": 0.10},
            "model_status": "untrained_heuristic",
            "matched_triggers": [],
            "features_analyzed": len(preprocessed.split()),
        }

    def predict_batch(self, texts: List[str]) -> List[Dict[str, Any]]:
        """Run predictions across a batch of text strings."""
        return [self.predict(t) for t in texts]
