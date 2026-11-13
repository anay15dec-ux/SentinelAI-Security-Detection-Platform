"""Verification script to test SentinelAI API endpoints and database persistence."""

import json
import os
import sys

# Ensure root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.database import SessionLocal
from backend.app.models.models import Email, MLPrediction, URLScan, Alert, ScanHistory

client = TestClient(app)

print("=" * 70)
print("1. TESTING HEALTH CHECK ENDPOINT")
print("=" * 70)
res = client.get("/api/health")
print(f"Status Code: {res.status_code}")
print(f"Response: {json.dumps(res.json(), indent=2)}")
assert res.status_code == 200
assert res.json()["status"] == "ok"

print("\n" + "=" * 70)
print("2. TESTING URL SCAN (Legitimate URL)")
print("URL: https://www.google.com/search?q=cybersecurity")
print("=" * 70)
res_legit = client.post("/api/urls/scan", json={"url": "https://www.google.com/search?q=cybersecurity"})
print(f"Status Code: {res_legit.status_code}")
legit_data = res_legit.json()
print(f"Domain: {legit_data.get('domain')}")
print(f"Risk Score: {legit_data.get('risk_score')}")
print(f"Risk Level: {legit_data.get('risk_level')}")
print(f"Reasons: {legit_data.get('reasons')}")
assert res_legit.status_code == 200
assert legit_data.get("risk_level") in ("minimal", "low")

print("\n" + "=" * 70)
print("3. TESTING URL SCAN (Synthetic Phishing URL)")
print("URL: http://paypal-account-verify.invalid/login?id=8381")
print("=" * 70)
res_phish = client.post("/api/urls/scan", json={"url": "http://paypal-account-verify.invalid/login?id=8381"})
print(f"Status Code: {res_phish.status_code}")
phish_data = res_phish.json()
print(f"Domain: {phish_data.get('domain')}")
print(f"Risk Score: {phish_data.get('risk_score')}")
print(f"Risk Level: {phish_data.get('risk_level')}")
print(f"Reasons: {phish_data.get('reasons')}")
assert res_phish.status_code == 200
assert phish_data.get("risk_score") >= 25

print("\n" + "=" * 70)
print("4. TESTING SYNTHETIC EMAIL SCAN (Phishing Email with Embedded URL & Bad Headers)")
print("=" * 70)
email_payload = {
    "sender": "security@paypal-verify.invalid",
    "receiver": "user@target-enterprise.invalid",
    "subject": "URGENT: Verify your account",
    "body": "Your account has been locked. Verify at http://paypal-account-verify.invalid/login?id=8381 immediately.",
    "raw_headers": (
        "From: Security <security@paypal-verify.invalid>\n"
        "Reply-To: attacker@mail.invalid\n"
        "Authentication-Results: spf=fail; dkim=fail; dmarc=fail"
    )
}
res_email = client.post("/api/emails/scan", json=email_payload)
print(f"Status Code: {res_email.status_code}")
email_data = res_email.json()
print(f"Email ID: {email_data.get('id')}")
print(f"Sender: {email_data.get('sender')}")
print(f"Subject: {email_data.get('subject')}")
print(f"Is Phishing: {email_data.get('is_phishing')}")
print(f"Risk Score: {email_data.get('risk_score')}")
print(f"Risk Level: {email_data.get('risk_level')}")
print(f"Prediction: {email_data.get('prediction')}")
print(f"Confidence: {email_data.get('confidence')}")
print(f"SPF / DKIM / DMARC: {email_data.get('spf_result')} / {email_data.get('dkim_result')} / {email_data.get('dmarc_result')}")
print(f"Extracted URLs: {email_data.get('extracted_urls')}")
assert res_email.status_code == 200
assert email_data.get("risk_score") >= 50
assert email_data.get("risk_level") in ("suspicious", "high")

print("\n" + "=" * 70)
print("5. VERIFYING DATABASE PERSISTENCE IN database/sentinel.db")
print("=" * 70)
db = SessionLocal()
try:
    total_emails = db.query(Email).count()
    total_predictions = db.query(MLPrediction).count()
    total_urls = db.query(URLScan).count()
    total_alerts = db.query(Alert).count()
    total_history = db.query(ScanHistory).count()

    print(f"Total Emails in DB: {total_emails}")
    print(f"Total ML Predictions in DB: {total_predictions}")
    print(f"Total URL Scans in DB: {total_urls}")
    print(f"Total Alerts in DB: {total_alerts}")
    print(f"Total Scan History entries in DB: {total_history}")

    # Check latest email
    latest_email = db.query(Email).order_by(Email.id.desc()).first()
    if latest_email:
        print(f"Latest Email: [{latest_email.id}] {latest_email.subject} (Score: {latest_email.risk_score})")

    # Check latest alerts
    latest_alerts = db.query(Alert).order_by(Alert.id.desc()).limit(3).all()
    for a in latest_alerts:
        print(f"Alert [{a.id}] ({a.severity.upper()}): {a.title}")

    assert total_emails > 0
    assert total_urls > 0
finally:
    db.close()

print("\n" + "=" * 70)
print("6. VERIFYING DASHBOARD STATS AGGREGATION")
print("=" * 70)
res_stats = client.get("/api/dashboard/stats")
print(f"Status Code: {res_stats.status_code}")
stats = res_stats.json()
print(f"Stats: {json.dumps(stats, indent=2)}")
assert res_stats.status_code == 200

print("\n>>> ALL VERIFICATION CHECKS PASSED SUCCESSFULLY! <<<")
