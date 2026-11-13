"""Dashboard & alert endpoints."""

from __future__ import annotations

import json
import os
import sys
from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.database import get_db
from backend.app.models.models import (
    Alert,
    Email,
    NetworkEvent,
    ScanHistory,
    URLScan,
    VulnerabilityFinding,
    WebsiteAssessment,
)
from backend.app.schemas.schemas import AlertResponse, DashboardStats, ScanHistoryResponse
from backend.app.services.alert_service import get_alerts, mark_read
from backend.app.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStats)
def dashboard_stats(db: Session = Depends(get_db)):
    """Aggregate statistics across all modules."""
    total_emails = db.query(func.count(Email.id)).scalar() or 0
    phishing = db.query(func.count(Email.id)).filter(Email.is_phishing == True).scalar() or 0  # noqa: E712
    spam = db.query(func.count(Email.id)).filter(Email.is_spam == True).scalar() or 0  # noqa: E712
    malicious_urls = db.query(func.count(URLScan.id)).filter(URLScan.risk_level == "high").scalar() or 0
    suspicious_sites = db.query(func.count(WebsiteAssessment.id)).filter(
        WebsiteAssessment.risk_level.in_(["high", "suspicious"])
    ).scalar() or 0

    # Auth failures = emails where SPF/DKIM/DMARC data indicates failure (approximated by high-risk emails)
    auth_failures = db.query(func.count(Email.id)).filter(Email.risk_score >= 60).scalar() or 0

    network_anomalies = db.query(func.count(NetworkEvent.id)).filter(
        NetworkEvent.is_suspicious == True  # noqa: E712
    ).scalar() or 0

    vuln_findings = db.query(func.count(VulnerabilityFinding.id)).scalar() or 0

    # Recent alerts
    recent = get_alerts(db, limit=10)
    recent_alerts = [
        {
            "id": a.id,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "title": a.title,
            "created_at": a.created_at.isoformat() if a.created_at else "",
        }
        for a in recent
    ]

    # Risk distribution
    low = db.query(func.count(Email.id)).filter(Email.risk_score < 30).scalar() or 0
    suspicious_count = db.query(func.count(Email.id)).filter(
        Email.risk_score >= 30, Email.risk_score < 60
    ).scalar() or 0
    high = db.query(func.count(Email.id)).filter(Email.risk_score >= 60).scalar() or 0

    return DashboardStats(
        total_emails_scanned=total_emails,
        phishing_detected=phishing,
        spam_detected=spam,
        malicious_urls=malicious_urls,
        suspicious_websites=suspicious_sites,
        auth_failures=auth_failures,
        network_anomalies=network_anomalies,
        vuln_findings=vuln_findings,
        recent_alerts=recent_alerts,
        risk_distribution={"low": low, "suspicious": suspicious_count, "high": high},
    )


@router.get("/alerts", response_model=List[AlertResponse])
def list_alerts(
    limit: int = Query(50, ge=1, le=200),
    is_read: Optional[bool] = Query(None),
    db: Session = Depends(get_db),
):
    """List recent alerts with optional read-status filter."""
    unread_only = is_read is False if is_read is not None else False
    alerts = get_alerts(db, limit=limit, unread_only=unread_only)
    return [
        AlertResponse(
            id=a.id,
            alert_type=a.alert_type or "",
            severity=a.severity or "",
            title=a.title or "",
            description=a.description or "",
            source_module=a.source_module or "",
            is_read=a.is_read or False,
            created_at=a.created_at.isoformat() if a.created_at else "",
        )
        for a in alerts
    ]


@router.patch("/alerts/{alert_id}/read")
def mark_alert_read(alert_id: int, db: Session = Depends(get_db)):
    """Mark a single alert as read."""
    alert = mark_read(db, alert_id)
    if not alert:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"status": "ok", "alert_id": alert_id}


@router.get("/history", response_model=List[ScanHistoryResponse])
def scan_history(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """List scan history with pagination."""
    records = (
        db.query(ScanHistory)
        .order_by(ScanHistory.started_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    results = []
    for r in records:
        summary = None
        if r.result_summary:
            try:
                summary = json.loads(r.result_summary)
            except (json.JSONDecodeError, TypeError):
                summary = {"raw": r.result_summary}
        results.append(
            ScanHistoryResponse(
                id=r.id,
                scan_type=r.scan_type or "",
                target=r.target or "",
                status=r.status or "",
                result_summary=summary,
                started_at=r.started_at.isoformat() if r.started_at else "",
                completed_at=r.completed_at.isoformat() if r.completed_at else None,
            )
        )
    return results
