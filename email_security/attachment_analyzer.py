"""Email attachment risk analyzer for SentinelAI."""

from __future__ import annotations

import os
from typing import Any, Dict, List

# Executable and script extensions commonly weaponized in phishing
DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".scr", ".pif", ".com", ".js", ".jse",
    ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".ps1xml", ".msi", ".msp",
    ".jar", ".hta", ".cpl", ".iso", ".img", ".vhd", ".vhdx", ".lnk",
    ".dll", ".sys", ".reg", ".docm", ".xlsm", ".pptm"
}

# Suspicious MIME types
SUSPICIOUS_MIME_TYPES = {
    "application/x-msdownload",
    "application/x-executable",
    "application/x-msdos-program",
    "application/x-bat",
    "application/x-vbs",
    "application/javascript",
}


def analyze_attachments(attachments: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Analyze email attachment metadata for high-risk extensions and camouflage.

    Args:
        attachments: List of dictionaries with keys 'filename', 'content_type', 'size'.

    Returns:
        Dict containing total_attachments, suspicious_count, risk_score, and detailed findings.
    """
    findings = []
    suspicious_count = 0

    for att in attachments:
        filename = (att.get("filename") or "").strip()
        content_type = (att.get("content_type") or "").strip().lower()
        size = att.get("size", 0)

        ext = os.path.splitext(filename)[1].lower()

        # 1. Direct dangerous extension
        if ext in DANGEROUS_EXTENSIONS:
            suspicious_count += 1
            findings.append({
                "filename": filename,
                "issue": f"Directly executable or script extension ({ext})",
                "severity": "high",
                "evidence": f"Extension '{ext}' matched dangerous executable profile",
            })

        # 2. Double extension trick (e.g., invoice.pdf.exe, report.docx.js)
        parts = filename.split(".")
        if len(parts) > 2:
            second_last = "." + parts[-2].lower()
            last = "." + parts[-1].lower()
            decoy_extensions = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".txt", ".jpg", ".png"}
            if second_last in decoy_extensions and last in DANGEROUS_EXTENSIONS:
                suspicious_count += 1
                findings.append({
                    "filename": filename,
                    "issue": "Double extension masking (camouflage)",
                    "severity": "critical",
                    "evidence": f"File uses decoy '{second_last}' preceding executable '{last}'",
                })

        # 3. Mismatched or dangerous MIME type
        if content_type in SUSPICIOUS_MIME_TYPES and ext not in DANGEROUS_EXTENSIONS:
            suspicious_count += 1
            findings.append({
                "filename": filename,
                "issue": "Suspicious binary MIME type for declared extension",
                "severity": "medium",
                "evidence": f"Declared content-type '{content_type}' indicates executable payload",
            })

    total = len(attachments)
    risk_score = 0.0
    if total > 0:
        if suspicious_count > 0:
            risk_score = min(100.0, 40.0 + (suspicious_count * 25.0))
        else:
            risk_score = 5.0  # nominal for having standard attachments

    return {
        "total_attachments": total,
        "suspicious_count": suspicious_count,
        "risk_score": risk_score,
        "findings": findings,
    }
