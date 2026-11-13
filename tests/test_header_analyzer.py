"""Tests for email header analysis, SPF/DKIM/DMARC, and routing anomalies."""

from email_security.header_analyzer import HeaderAnalyzer


def test_clean_authenticated_headers():
    clean_headers = """From: Support <support@google.com>
To: user@example.com
Subject: Account status
Date: Mon, 12 Nov 2026 12:00:00 +0000
Message-ID: <msg101@google.com>
Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass
Received: from mail.google.com by mx.google.com
"""
    analyzer = HeaderAnalyzer()
    res = analyzer.analyze(clean_headers)
    assert res["spf_result"] == "pass"
    assert res["dkim_result"] == "pass"
    assert res["dmarc_result"] == "pass"
    assert res["risk_level"] == "low"
    assert res["risk_score"] < 30.0


def test_spf_and_dkim_failure():
    failed_headers = """From: Payments <billing@paypal.com>
To: victim@example.com
Subject: Invoice overdue
Message-ID: <badmsg@spoofed>
Authentication-Results: mx.google.com; spf=fail (IP not authorized); dkim=fail; dmarc=fail
Received: from attacker.botnet.cc by mx.example.com
"""
    analyzer = HeaderAnalyzer()
    res = analyzer.analyze(failed_headers)
    assert res["spf_result"] == "fail"
    assert res["dkim_result"] == "fail"
    assert res["dmarc_result"] == "fail"
    assert res["risk_level"] == "high"
    assert res["risk_score"] >= 60.0


def test_from_vs_reply_to_mismatch():
    mismatched_headers = """From: IT Helpdesk <helpdesk@company.com>
Reply-To: attacker@evil-stealer.ru
Subject: Immediate mailbox migration required
Message-ID: <migration42@company.com>
Authentication-Results: mx.google.com; spf=pass; dkim=none; dmarc=none
"""
    analyzer = HeaderAnalyzer()
    res = analyzer.analyze(mismatched_headers)
    assert any("Reply-To domain" in anom for anom in res["anomalies"])
    assert res["risk_score"] >= 25.0
