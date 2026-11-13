"""Website phishing-analysis endpoints."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import List
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.database import get_db
from backend.app.models.models import ScanHistory, WebsiteAssessment
from backend.app.schemas.schemas import WebsiteAnalysisRequest, WebsiteAnalysisResponse
from backend.app.services.alert_service import create_alert
from backend.app.utils.logger import get_logger

try:
    from url_security.typosquatting_detector import check_typosquatting
    HAS_TYPO = True
except Exception:
    HAS_TYPO = False

logger = get_logger(__name__)
router = APIRouter(prefix="/websites", tags=["Website Analyzer"])


@router.post("/analyze", response_model=WebsiteAnalysisResponse)
def analyze_website(request: WebsiteAnalysisRequest, db: Session = Depends(get_db)):
    """Analyze a website URL for phishing, brand impersonation, and typosquatting indicators."""
    now = datetime.now(timezone.utc)
    parsed = urlparse(request.url)
    hostname = parsed.hostname or request.url
    domain = hostname

    # Extract clean domain
    parts = hostname.split(".")
    if len(parts) >= 2:
        domain = ".".join(parts[-2:])

    # 1. Typosquatting Analysis
    typo_result = {"is_typosquatting": False, "similarity_score": 0.0, "matched_brand": "", "technique": ""}
    if HAS_TYPO:
        typo_result = check_typosquatting(hostname)

    typo_score = float(typo_result.get("similarity_score", 0.0))
    is_typosquatting = typo_result.get("is_typosquatting", False)
    matched_brand = typo_result.get("matched_brand", "")
    technique = typo_result.get("technique", "")

    # 2. Heuristics based on URL structure and path
    url_lower = request.url.lower()
    has_login_form = any(kw in url_lower for kw in ("login", "signin", "log-in", "sign-in", "auth", "account", "verify"))
    has_external_form = False  # Static analysis without live DOM; will be populated by Chrome extension when available

    reasons: List[str] = []

    if is_typosquatting:
        reasons.append(
            f"Brand impersonation detected: Domain mimics well-known brand '{matched_brand}' "
            f"via {technique.replace('_', ' ')} (similarity: {typo_score * 100:.1f}%)"
        )

    if has_login_form:
        reasons.append("URL path pattern suggests an authentication or credential entry interface")

    if parsed.scheme != "https":
        reasons.append("Website does not enforce HTTPS encryption")

    # 3. Risk scoring
    score = 0.0
    if is_typosquatting:
        score += 45.0
    if has_login_form:
        score += 25.0
    if parsed.scheme != "https":
        score += 20.0

    score = min(100.0, score)

    if score >= 60.0:
        risk_level = "high"
    elif score >= 30.0:
        risk_level = "suspicious"
    else:
        risk_level = "low"

    # Persist assessment record
    assessment = WebsiteAssessment(
        url=request.url,
        domain=domain,
        has_login_form=has_login_form,
        has_external_form_action=has_external_form,
        brand_similarity=json.dumps(typo_result),
        typosquatting_score=typo_score,
        risk_score=score,
        risk_level=risk_level,
        reasons=json.dumps(reasons),
        scanned_at=now,
    )
    db.add(assessment)
    db.flush()

    if risk_level == "high":
        create_alert(
            db=db,
            alert_type="website_spoofing",
            severity="high",
            title=f"Deceptive website detected: {domain}",
            description=f"Target: {request.url}. {reasons[0] if reasons else 'High risk site.'}",
            source_module="website_analyzer",
            reference_id=assessment.id,
        )

    history = ScanHistory(
        scan_type="website",
        target=request.url,
        status="completed",
        result_summary=json.dumps({"risk_score": score, "risk_level": risk_level, "matched_brand": matched_brand}),
        started_at=now,
        completed_at=datetime.now(timezone.utc),
    )
    db.add(history)
    db.commit()
    db.refresh(assessment)

    return WebsiteAnalysisResponse(
        id=assessment.id,
        url=assessment.url,
        domain=assessment.domain,
        risk_score=assessment.risk_score,
        risk_level=assessment.risk_level,
        has_login_form=assessment.has_login_form,
        has_external_form_action=assessment.has_external_form_action,
        typosquatting_score=assessment.typosquatting_score,
        reasons=reasons,
        scanned_at=assessment.scanned_at.isoformat() if assessment.scanned_at else now.isoformat(),
    )
