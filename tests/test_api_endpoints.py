"""Tests for FastAPI endpoints."""

def test_health_endpoint(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["version"] == "1.0.0"
    assert "database" in data


def test_url_scan_endpoint(client):
    res = client.post("/api/urls/scan", json={"url": "https://www.google.com"})
    assert res.status_code == 200
    data = res.json()
    assert "risk_score" in data
    assert "risk_level" in data
    assert data["domain"] in ("google.com", "www.google.com")


def test_email_scan_endpoint(client):
    res = client.post("/api/emails/scan", json={
        "sender": "alert@bank-update.tk",
        "subject": "Urgent account confirmation",
        "body": "Your bank account has been suspended. Please confirm your credentials at http://bank.tk/login immediately.",
    })
    assert res.status_code == 200
    data = res.json()
    assert "id" in data
    assert "risk_score" in data
    assert "risk_level" in data


def test_header_analyze_endpoint(client):
    res = client.post("/api/headers/analyze", json={
        "raw_headers": "From: test@example.com\nAuthentication-Results: spf=pass; dkim=pass; dmarc=pass"
    })
    assert res.status_code == 200
    data = res.json()
    assert data["spf_result"] == "pass"
    assert data["dkim_result"] == "pass"


def test_website_analyze_endpoint(client):
    res = client.post("/api/websites/analyze", json={
        "url": "http://g00gle.com/login"
    })
    assert res.status_code == 200
    data = res.json()
    assert "typosquatting_score" in data
    assert "risk_level" in data


def test_dashboard_stats_endpoint(client):
    res = client.get("/api/dashboard/stats")
    assert res.status_code == 200
    data = res.json()
    assert "total_emails_scanned" in data
    assert "phishing_detected" in data
    assert "recent_alerts" in data
