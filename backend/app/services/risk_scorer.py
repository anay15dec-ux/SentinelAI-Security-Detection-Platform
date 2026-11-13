"""Weighted risk-scoring engine for SentinelAI."""

from __future__ import annotations

from typing import Any, Dict, List


class RiskScorer:
    """Combines evidence from multiple analysis modules into one risk score."""

    WEIGHTS: Dict[str, int] = {
        "ml_prediction": 30,
        "url_analysis": 20,
        "reputation": 15,
        "spf_dkim_dmarc": 15,
        "header_anomalies": 10,
        "website_analysis": 10,
    }

    # ── component scorers ────────────────────────────────────────────────

    @staticmethod
    def _score_ml_prediction(data: Dict[str, Any]) -> tuple[float, List[str]]:
        """Score 0-100 based on ML prediction + confidence."""
        prediction = data.get("prediction", "").lower()
        confidence = float(data.get("confidence", 0))
        reasons: List[str] = []

        if prediction == "phishing":
            score = min(confidence * 100, 100)
            reasons.append(f"ML model predicted phishing (confidence {confidence:.0%})")
        elif prediction == "spam":
            score = min(confidence * 60, 60)
            reasons.append(f"ML model predicted spam (confidence {confidence:.0%})")
        elif prediction == "safe":
            score = max(0, 20 - confidence * 20)
        else:
            score = 30  # unknown prediction treated as moderate
            reasons.append("ML prediction inconclusive")
        return score, reasons

    @staticmethod
    def _score_url_analysis(data: Dict[str, Any]) -> tuple[float, List[str]]:
        """Score 0-100 based on URL feature flags."""
        score = 0.0
        reasons: List[str] = []

        if not data.get("is_https"):
            score += 20
            reasons.append("URL does not use HTTPS")
        if data.get("has_ip_address"):
            score += 25
            reasons.append("URL contains raw IP address")
        if data.get("is_shortened"):
            score += 15
            reasons.append("URL uses a shortener service")
        if data.get("is_punycode"):
            score += 15
            reasons.append("URL uses Punycode (possible IDN homograph)")
        if data.get("has_suspicious_keywords"):
            score += 15
            reasons.append("URL contains suspicious keywords")
        url_length = data.get("url_length", 0)
        if url_length > 100:
            score += 10
            reasons.append(f"Unusually long URL ({url_length} chars)")
        num_sub = data.get("num_subdomains", 0)
        if num_sub > 3:
            score += 10
            reasons.append(f"Excessive subdomains ({num_sub})")

        return min(score, 100), reasons

    @staticmethod
    def _score_reputation(data: Dict[str, Any]) -> tuple[float, List[str]]:
        status = data.get("status", "unknown").lower()
        reasons: List[str] = []
        if status == "malicious":
            return 100, ["Domain flagged as malicious by reputation service"]
        if status == "suspicious":
            return 60, ["Domain flagged as suspicious by reputation service"]
        if status == "unknown":
            return 40, ["Domain has no reputation data"]
        return 0, reasons  # clean / whitelisted

    @staticmethod
    def _score_spf_dkim_dmarc(data: Dict[str, Any]) -> tuple[float, List[str]]:
        score = 0.0
        reasons: List[str] = []
        for proto in ("spf", "dkim", "dmarc"):
            result = data.get(proto, "none").lower()
            if result in ("fail", "softfail", "none", "missing"):
                score += 33
                reasons.append(f"{proto.upper()} check: {result}")
        if score == 0:
            reasons.append("All email authentication checks passed")
        return min(score, 100), reasons

    @staticmethod
    def _score_header_anomalies(data: Dict[str, Any]) -> tuple[float, List[str]]:
        anomalies: List[str] = data.get("anomalies", [])
        count = len(anomalies)
        score = min(count * 25, 100)
        reasons = [f"Header anomaly: {a}" for a in anomalies]
        return score, reasons

    @staticmethod
    def _score_website_analysis(data: Dict[str, Any]) -> tuple[float, List[str]]:
        score = 0.0
        reasons: List[str] = []
        if data.get("has_login_form"):
            score += 30
            reasons.append("Page contains a login form")
        if data.get("has_external_form_action"):
            score += 30
            reasons.append("Form submits to an external domain")
        typo = data.get("typosquatting_score", 0)
        if typo > 0.5:
            score += 40
            reasons.append(f"Typosquatting score {typo:.2f}")
        elif typo > 0.2:
            score += 20
            reasons.append(f"Moderate typosquatting risk ({typo:.2f})")
        return min(score, 100), reasons

    # ── main entry point ─────────────────────────────────────────────────

    _SCORER_MAP = {
        "ml_prediction": _score_ml_prediction,
        "url_analysis": _score_url_analysis,
        "reputation": _score_reputation,
        "spf_dkim_dmarc": _score_spf_dkim_dmarc,
        "header_anomalies": _score_header_anomalies,
        "website_analysis": _score_website_analysis,
    }

    def calculate_risk(self, evidence: Dict[str, Any]) -> Dict[str, Any]:
        """Compute a weighted risk score from all available evidence.

        Returns
        -------
        dict with keys: score, level, reasons, evidence,
                        checks_completed, checks_unavailable
        """
        total_score = 0.0
        total_weight = 0
        all_reasons: List[str] = []
        checks_completed: List[str] = []
        checks_unavailable: List[str] = []

        for check_name, weight in self.WEIGHTS.items():
            if check_name not in evidence or evidence[check_name] is None:
                checks_unavailable.append(check_name)
                continue

            scorer = self._SCORER_MAP.get(check_name)
            if scorer is None:
                checks_unavailable.append(check_name)
                continue

            component_score, reasons = scorer(evidence[check_name])
            weighted = component_score * (weight / 100)
            total_score += weighted
            total_weight += weight
            all_reasons.extend(reasons)
            checks_completed.append(check_name)

        # Normalize to 0-100 based on weights that were actually used
        if total_weight > 0:
            final_score = round((total_score / total_weight) * 100, 2)
        else:
            final_score = 0.0

        # Classify
        if final_score >= 60:
            level = "high"
        elif final_score >= 30:
            level = "suspicious"
        else:
            level = "low"

        return {
            "score": final_score,
            "level": level,
            "reasons": all_reasons,
            "evidence": evidence,
            "checks_completed": checks_completed,
            "checks_unavailable": checks_unavailable,
        }
