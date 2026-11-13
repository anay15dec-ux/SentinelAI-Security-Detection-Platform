"""Tests for the centralized explainable risk-scoring engine."""

from backend.app.services.risk_scorer import RiskScorer


def test_clean_evidence_scores_low():
    scorer = RiskScorer()
    evidence = {
        "ml_prediction": {"prediction": "safe", "confidence": 0.90},
        "url_analysis": {"is_https": True, "has_ip_address": False, "has_suspicious_keywords": False},
        "reputation": {"status": "clean"},
        "spf_dkim_dmarc": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
    }
    res = scorer.calculate_risk(evidence)
    assert res["score"] < 30.0
    assert res["level"] == "low"
    assert "ml_prediction" in res["checks_completed"]
    assert "header_anomalies" in res["checks_unavailable"]


def test_phishing_ml_and_malicious_reputation():
    scorer = RiskScorer()
    evidence = {
        "ml_prediction": {"prediction": "phishing", "confidence": 0.95},
        "url_analysis": {"is_https": False, "has_ip_address": True, "has_suspicious_keywords": True},
        "reputation": {"status": "malicious"},
        "spf_dkim_dmarc": {"spf": "fail", "dkim": "fail", "dmarc": "fail"},
    }
    res = scorer.calculate_risk(evidence)
    assert res["score"] >= 60.0
    assert res["level"] == "high"
    assert len(res["reasons"]) > 0


def test_missing_data_not_counted_as_passed():
    scorer = RiskScorer()
    # Only URL analysis provided; all other modules missing
    evidence = {
        "url_analysis": {"is_https": True, "has_ip_address": False, "has_suspicious_keywords": False},
    }
    res = scorer.calculate_risk(evidence)
    assert "ml_prediction" in res["checks_unavailable"]
    assert "reputation" in res["checks_unavailable"]
    assert "spf_dkim_dmarc" in res["checks_unavailable"]
    assert len(res["checks_completed"]) == 1
