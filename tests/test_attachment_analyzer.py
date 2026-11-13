"""Tests for email attachment security analyzer."""

from email_security.attachment_analyzer import analyze_attachments


def test_safe_pdf_attachment():
    attachments = [
        {"filename": "project_report.pdf", "content_type": "application/pdf", "size": 102400}
    ]
    res = analyze_attachments(attachments)
    assert res["suspicious_count"] == 0
    assert len(res["findings"]) == 0
    assert res["risk_score"] < 20.0


def test_dangerous_executable_attachment():
    attachments = [
        {"filename": "invoice_update.exe", "content_type": "application/x-msdownload", "size": 52400}
    ]
    res = analyze_attachments(attachments)
    assert res["suspicious_count"] == 1
    assert any("Executable" in f["issue"] or "executable" in f["issue"].lower() for f in res["findings"])
    assert res["risk_score"] >= 60.0


def test_double_extension_camouflage():
    attachments = [
        {"filename": "statement.pdf.exe", "content_type": "application/octet-stream", "size": 4096}
    ]
    res = analyze_attachments(attachments)
    assert res["suspicious_count"] >= 1
    assert any("Double extension" in f["issue"] for f in res["findings"])
