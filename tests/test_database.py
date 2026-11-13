"""Tests for database tables, models, and relationships."""

from datetime import datetime, timezone
from backend.app.models.models import Alert, Email, EmailHeader, URLScan, ScanHistory


def test_insert_and_query_email(db_session):
    now = datetime.now(timezone.utc)
    email = Email(
        message_id="test-msg-001",
        sender="sender@example.com",
        subject="Database Test Email",
        body_text="Testing database persistence.",
        is_phishing=False,
        risk_score=15.0,
        scanned_at=now,
    )
    db_session.add(email)
    db_session.commit()

    queried = db_session.query(Email).filter(Email.message_id == "test-msg-001").first()
    assert queried is not None
    assert queried.sender == "sender@example.com"
    assert queried.is_phishing is False
    assert queried.risk_score == 15.0


def test_insert_and_query_url_scan(db_session):
    url_scan = URLScan(
        url="https://test-threat.tk/verify",
        domain="test-threat.tk",
        is_https=True,
        risk_score=45.0,
        risk_level="suspicious",
    )
    db_session.add(url_scan)
    db_session.commit()

    queried = db_session.query(URLScan).filter(URLScan.domain == "test-threat.tk").first()
    assert queried is not None
    assert queried.risk_level == "suspicious"


def test_insert_and_query_alert(db_session):
    alert = Alert(
        alert_type="phishing",
        severity="high",
        title="High Risk Detected",
        description="Test alert generation.",
        source_module="email_scanner",
    )
    db_session.add(alert)
    db_session.commit()

    alerts = db_session.query(Alert).all()
    assert len(alerts) >= 1
    assert alerts[0].severity == "high"
