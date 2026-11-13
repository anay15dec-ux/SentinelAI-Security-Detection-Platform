"""Tests for URL feature extraction and risk analysis."""

import pytest
from url_security.url_analyzer import URLAnalyzer


@pytest.fixture
def analyzer():
    return URLAnalyzer()


def test_safe_https_url(analyzer):
    res = analyzer.analyze_url("https://www.google.com/search?q=cybersecurity")
    assert res["is_https"] is True
    assert res["has_ip_address"] is False
    assert res["is_shortened"] is False
    assert res["risk_level"] in ("low", "safe", "minimal")
    assert res["risk_score"] < 30.0


def test_suspicious_tld_and_keywords(analyzer):
    res = analyzer.analyze_url("http://bank-secure-login-verify.tk/account")
    assert res["is_https"] is False
    assert res["has_suspicious_keywords"] is True
    assert "tk" in res.get("tld", "")
    assert res["risk_score"] >= 30.0
    assert any("keywords" in r.lower() or "https" in r.lower() for r in res["reasons"])


def test_ip_address_url(analyzer):
    res = analyzer.analyze_url("http://192.168.1.100/admin/login")
    assert res["has_ip_address"] is True
    assert any("ip address" in r.lower() for r in res["reasons"])


def test_url_shortener_detection(analyzer):
    res = analyzer.analyze_url("https://bit.ly/3xY9kL")
    assert res["is_shortened"] is True
    assert any("shortener" in r.lower() for r in res["reasons"])


def test_punycode_detection(analyzer):
    res = analyzer.analyze_url("https://xn--pple-43d.com/store")
    assert res["is_punycode"] is True
    assert any("punycode" in r.lower() for r in res["reasons"])
