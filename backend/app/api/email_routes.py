"""Email scanning endpoints."""

from __future__ import annotations

import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

# Allow importing project-level modules
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.database import get_db
from backend.app.models.models import Email, EmailHeader, MLPrediction, ScanHistory, URLScan
from backend.app.schemas.schemas import EmailScanRequest, EmailScanResponse
from backend.app.services.alert_service import create_alert
from backend.app.services.risk_scorer import RiskScorer
from backend.app.utils.logger import get_logger

try:
    from ml_engine.prediction.predictor import EmailPredictor
    predictor = EmailPredictor()
except Exception:
    predictor = None

try:
    from url_security.url_analyzer import URLAnalyzer
    url_analyzer = URLAnalyzer()
except Exception:
    url_analyzer = None

try:
    from url_security.url_extractor import extract_all_urls
except Exception:
    extract_all_urls = None

try:
    from email_security.header_analyzer import HeaderAnalyzer
    header_analyzer = HeaderAnalyzer()
except Exception:
    header_analyzer = None

logger = get_logger(__name__)
router = APIRouter(prefix="/emails", tags=["Email Scanner"])
scorer = RiskScorer()


def _scan_and_store_email(
    sender: str,
    receiver: Optional[str],
    subject: str,
    body: str,
    raw_headers: Optional[str],
    db: Session,
    message_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute end-to-end email analysis and persist findings to the database."""
    now = datetime.now(timezone.utc)
    msg_id = message_id or str(uuid.uuid4())

    full_text = f"{subject}\n\n{body}"

    # 1. ML inference
    ml_result: Dict[str, Any] = {}
    if predictor:
        ml_result = predictor.predict(full_text)
    else:
        # Fallback keyword scan
        lower = full_text.lower()
        phish_keywords = ["verify your account", "account suspended", "urgent action required", "password expired"]
        matches = [kw for kw in phish_keywords if kw in lower]
        if matches:
            ml_result = {"prediction": "phishing", "confidence": 0.85, "model_status": "keyword_fallback"}
        else:
            ml_result = {"prediction": "legitimate", "confidence": 0.80, "model_status": "keyword_fallback"}

    # 2. URL extraction and analysis
    extracted_urls = []
    if extract_all_urls:
        extracted_urls = extract_all_urls(text=body)
    else:
        extracted_urls = re.findall(r"https?://[^\s\"'<>]+", body)

    url_evidences = []
    highest_url_score = 0.0
    for u in extracted_urls[:10]:
        if url_analyzer:
            u_res = url_analyzer.analyze_url(u)
            url_evidences.append(u_res)
            highest_url_score = max(highest_url_score, u_res.get("risk_score", 0.0))
        else:
            url_evidences.append({"url": u, "is_https": u.startswith("https://")})

    # 3. Header analysis
    header_res: Dict[str, Any] = {}
    if raw_headers and header_analyzer:
        header_res = header_analyzer.analyze(raw_headers)

    # 4. Central Risk Scoring
    evidence: Dict[str, Any] = {
        "ml_prediction": ml_result,
    }
    if url_evidences:
        evidence["url_analysis"] = url_evidences[0]
    if header_res:
        evidence["spf_dkim_dmarc"] = {
            "spf": header_res.get("spf_result", "none"),
            "dkim": header_res.get("dkim_result", "none"),
            "dmarc": header_res.get("dmarc_result", "none"),
        }
        evidence["header_anomalies"] = {
            "anomalies": header_res.get("anomalies", []),
        }

    risk = scorer.calculate_risk(evidence)

    is_phishing = risk["level"] == "high" or ml_result.get("prediction") == "phishing"
    is_spam = ml_result.get("prediction") == "spam"

    # 5. Persist Email
    email_record = Email(
        message_id=msg_id,
        sender=sender,
        receiver=receiver or "",
        subject=subject or "(No Subject)",
        body_text=body,
        raw_headers=raw_headers or "",
        is_phishing=is_phishing,
        is_spam=is_spam,
        risk_score=risk["score"],
        scanned_at=now,
    )
    db.add(email_record)
    db.flush()

    # 6. Persist ML Prediction
    pred_record = MLPrediction(
        email_id=email_record.id,
        model_name="EmailPredictor" if predictor and predictor.is_trained else "HeuristicFallback",
        prediction=ml_result.get("prediction", "unknown"),
        confidence=ml_result.get("confidence", 0.0),
        features=json.dumps(ml_result),
    )
    db.add(pred_record)

    # 7. Persist Extracted URL Scans
    for u_info in url_evidences:
        url_scan = URLScan(
            url=u_info.get("url", ""),
            domain=u_info.get("domain", ""),
            tld=u_info.get("tld", ""),
            is_https=u_info.get("is_https", False),
            url_length=u_info.get("url_length", 0),
            source="email_embedded",
            risk_score=u_info.get("risk_score", 0.0),
            risk_level=u_info.get("risk_level", "low"),
            reasons=json.dumps(u_info.get("reasons", [])),
        )
        db.add(url_scan)

    # 8. Create Alert if High Risk
    if risk["level"] == "high":
        create_alert(
            db=db,
            alert_type="phishing" if is_phishing else "spam",
            severity="high",
            title=f"Phishing threat detected: {subject[:40]}",
            description=f"Sender: {sender}. Risk Score: {risk['score']}/100. Reasons: {', '.join(risk['reasons'][:2])}",
            source_module="email_scanner",
            reference_id=email_record.id,
        )

    # 9. Persist Scan History
    history = ScanHistory(
        scan_type="email",
        target=sender,
        status="completed",
        result_summary=json.dumps({
            "risk_score": risk["score"],
            "risk_level": risk["level"],
            "is_phishing": is_phishing,
            "is_spam": is_spam,
        }),
        started_at=now,
        completed_at=datetime.now(timezone.utc),
    )
    db.add(history)
    db.commit()
    db.refresh(email_record)

    return {
        "id": email_record.id,
        "message_id": email_record.message_id,
        "sender": email_record.sender,
        "subject": email_record.subject,
        "is_phishing": email_record.is_phishing,
        "is_spam": email_record.is_spam,
        "risk_score": email_record.risk_score,
        "risk_level": risk["level"],
        "reasons": risk["reasons"],
        "scanned_at": email_record.scanned_at.isoformat() if email_record.scanned_at else now.isoformat(),
    }


@router.post("/scan", response_model=EmailScanResponse)
def scan_email(request: EmailScanRequest, db: Session = Depends(get_db)):
    """Scan submitted email content for phishing, spam, and header anomalies."""
    result = _scan_and_store_email(
        sender=request.sender,
        receiver=request.receiver,
        subject=request.subject,
        body=request.body,
        raw_headers=request.raw_headers,
        db=db,
    )
    return EmailScanResponse(**result)


@router.get("/", response_model=List[EmailScanResponse])
def list_emails(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """List scanned emails with pagination."""
    emails = db.query(Email).order_by(Email.created_at.desc()).offset(skip).limit(limit).all()
    results = []
    for e in emails:
        results.append(
            EmailScanResponse(
                id=e.id,
                message_id=e.message_id or "",
                sender=e.sender or "",
                subject=e.subject or "",
                is_phishing=e.is_phishing or False,
                is_spam=e.is_spam or False,
                risk_score=e.risk_score or 0.0,
                risk_level="high" if (e.risk_score or 0) >= 60 else ("suspicious" if (e.risk_score or 0) >= 30 else "low"),
                reasons=[],
                scanned_at=e.scanned_at.isoformat() if e.scanned_at else "",
            )
        )
    return results


@router.get("/{email_id}", response_model=EmailScanResponse)
def get_email(email_id: int, db: Session = Depends(get_db)):
    """Get a single scanned email by ID."""
    email_record = db.query(Email).filter(Email.id == email_id).first()
    if not email_record:
        raise HTTPException(status_code=404, detail="Email not found")
    return EmailScanResponse(
        id=email_record.id,
        message_id=email_record.message_id or "",
        sender=email_record.sender or "",
        subject=email_record.subject or "",
        is_phishing=email_record.is_phishing or False,
        is_spam=email_record.is_spam or False,
        risk_score=email_record.risk_score or 0.0,
        risk_level="high" if (email_record.risk_score or 0) >= 60 else ("suspicious" if (email_record.risk_score or 0) >= 30 else "low"),
        reasons=[],
        scanned_at=email_record.scanned_at.isoformat() if email_record.scanned_at else "",
    )
