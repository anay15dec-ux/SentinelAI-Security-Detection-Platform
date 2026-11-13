"""Tests for email message parsing, MIME decoding, and extraction."""

from email_security.email_parser import parse_email_content


def test_parse_structured_dict():
    sample_dict = {
        "sender": "sender@test.com",
        "subject": "Test Subject",
        "body": "Hello, visit https://example.com for info.",
    }
    parsed = parse_email_content(sample_dict)
    assert parsed["sender"] == "sender@test.com"
    assert parsed["subject"] == "Test Subject"
    assert "https://example.com" in parsed["embedded_urls"]


def test_parse_rfc822_mime_raw_string():
    raw_rfc822 = """From: Security Alert <security@bank.com>
To: user@domain.com
Subject: Action Needed: Password Reset
Date: Mon, 12 Nov 2026 10:00:00 +0000
Message-ID: <unique-message-id-123@bank.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Your password was recently requested to be changed.
If this was not you, visit http://bank-verify.com to cancel.
"""
    parsed = parse_email_content(raw_rfc822)
    assert "security@bank.com" in parsed["sender"]
    assert parsed["subject"] == "Action Needed: Password Reset"
    assert parsed["message_id"] == "unique-message-id-123@bank.com"
    assert "http://bank-verify.com" in parsed["embedded_urls"]
    assert "Your password was recently requested" in parsed["body_text"]
