"""Tests for typosquatting and brand impersonation detection."""

from url_security.typosquatting_detector import check_typosquatting


def test_legitimate_brand_domain():
    # Exact brand match should not be flagged as typosquatting
    res = check_typosquatting("google.com")
    assert res["is_typosquatting"] is False


def test_homoglyph_brand_substitution():
    # '0' substituted for 'o'
    res = check_typosquatting("g00gle.com")
    assert res["is_typosquatting"] is True
    assert res["matched_brand"] == "google"
    assert res["technique"] == "homoglyph_substitution"

    # '1' substituted for 'l'
    res_paypal = check_typosquatting("paypa1.com")
    assert res_paypal["is_typosquatting"] is True
    assert res_paypal["matched_brand"] == "paypal"


def test_brand_as_subdomain():
    # paypal brand as subdomain of unrelated domain
    res = check_typosquatting("paypal.login-verification-server.tk")
    assert res["is_typosquatting"] is True
    assert res["matched_brand"] == "paypal"
    assert res["technique"] == "brand_as_subdomain"


def test_unrelated_safe_domain():
    res = check_typosquatting("academic-research-center.org")
    assert res["is_typosquatting"] is False
