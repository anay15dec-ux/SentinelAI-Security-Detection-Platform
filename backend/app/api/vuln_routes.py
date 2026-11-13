"""Vulnerability scanning endpoints."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.config import settings
from backend.app.database import get_db
from backend.app.models.models import VulnerabilityFinding, ScanHistory
from backend.app.schemas.schemas import VulnScanRequest, VulnScanResponse
from backend.app.services.alert_service import create_alert
from backend.app.utils.logger import get_logger

try:
    from vulnerability_scanner.scanner import scan as external_vuln_scan  # type: ignore
    HAS_VULN_SCANNER = True
except ImportError:
    HAS_VULN_SCANNER = False

logger = get_logger(__name__)
router = APIRouter(prefix="/vuln", tags=["Vulnerability Scanner"])


@router.post("/scan", response_model=VulnScanResponse)
def vuln_scan(request: VulnScanRequest, db: Session = Depends(get_db)):
    """Run a vulnerability scan against the target URL."""
    now = datetime.now(timezone.utc)

    # Validate target is in the allow-list
    parsed = urlparse(request.target_url)
    hostname = parsed.hostname or ""
    allowed = settings.vuln_scan_allowed_hosts_list
    if hostname not in allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Host '{hostname}' is not in the allowed scan targets: {allowed}",
        )

    history = ScanHistory(
        scan_type="vulnerability",
        target=request.target_url,
        status="running",
        started_at=now,
    )
    db.add(history)
    db.flush()

    findings: list[dict] = []

    if HAS_VULN_SCANNER:
        try:
            results = external_vuln_scan(
                target=request.target_url,
                check_sql_injection=request.check_sql_injection,
                timeout=settings.VULN_SCAN_TIMEOUT,
            )
            for r in results:
                finding = VulnerabilityFinding(
                    target_url=request.target_url,
                    finding_type=r.get("type", "unknown"),
                    severity=r.get("severity", "info"),
                    description=r.get("description", ""),
                    evidence=r.get("evidence", ""),
                    scanned_at=now,
                )
                db.add(finding)
                findings.append(r)
        except Exception as exc:
            logger.error("Vulnerability scan failed: %s", exc)
            history.status = "error"
            history.result_summary = json.dumps({"error": str(exc)})
            db.commit()
            raise HTTPException(status_code=500, detail=f"Scan failed: {exc}")
    else:
        # Without the external scanner, return a placeholder result
        findings = [
            {
                "type": "info",
                "severity": "info",
                "description": (
                    "External vulnerability_scanner module not available. "
                    "Install it for active scanning capabilities."
                ),
                "evidence": "",
            }
        ]

    # Determine overall risk level
    severities = [f.get("severity", "info") for f in findings]
    if "critical" in severities:
        risk_level = "critical"
    elif "high" in severities:
        risk_level = "high"
    elif "medium" in severities:
        risk_level = "medium"
    elif "low" in severities:
        risk_level = "low"
    else:
        risk_level = "info"

    if risk_level in ("critical", "high"):
        create_alert(
            db,
            alert_type="vulnerability",
            severity=risk_level,
            title=f"Vulnerability found on {hostname}",
            description=f"{len(findings)} finding(s) at severity {risk_level}",
            source_module="vulnerability_scanner",
        )

    history.status = "completed"
    history.result_summary = json.dumps({"findings_count": len(findings), "risk_level": risk_level})
    history.completed_at = datetime.now(timezone.utc)
    db.commit()

    return VulnScanResponse(
        target_url=request.target_url,
        findings=findings,
        risk_level=risk_level,
        scanned_at=now.isoformat(),
    )
