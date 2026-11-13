"""URL scanning endpoints."""

from __future__ import annotations

import json
import re
import sys
import os
from datetime import datetime, timezone
from typing import List
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.database import get_db
from backend.app.models.models import URLScan, ScanHistory
from backend.app.schemas.schemas import URLScanRequest, URLScanResponse
from backend.app.services.alert_service import create_alert
from backend.app.utils.logger import get_logger

try:
    from url_security.url_analyzer import analyze_url as external_analyze_url  # type: ignore
    HAS_URL_ANALYZER = True
except ImportError:
    HAS_URL_ANALYZER = False

try:
    import tldextract
    _extract = tldextract.TLDExtract(suffix_list_urls=())
    HAS_TLDEXTRACT = True
except ImportError:
    _extract = None
    HAS_TLDEXTRACT = False

logger = get_logger(__name__)
router = APIRouter(prefix="/urls", tags=["URL Scanner"])

_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "short.io"}
_SUSPICIOUS_KEYWORDS = {"login", "verify", "secure", "account", "update", "confirm", "banking", "paypal", "signin", "password"}


def _basic_url_analysis(url: str) -> dict:
    """Perform inline URL analysis without external modules."""
    parsed = urlparse(url)
    domain_full = parsed.hostname or ""
    is_https = parsed.scheme == "https"
    url_length = len(url)

    # TLD extraction
    tld = ""
    subdomain_count = 0
    domain_registered = domain_full
    if HAS_TLDEXTRACT and _extract:
        ext = _extract(url)
        tld = ext.suffix
        domain_registered = getattr(ext, "top_domain_under_public_suffix", None) or domain_full
        subdomain_count = len(ext.subdomain.split(".")) if ext.subdomain else 0
    else:
        parts = domain_full.split(".")
        if len(parts) >= 2:
            tld = parts[-1]
            domain_registered = ".".join(parts[-2:])
            subdomain_count = max(0, len(parts) - 2)

    has_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain_full))
    is_shortened = domain_full.lower() in _SHORTENERS
    is_punycode = "xn--" in domain_full.lower()
    has_suspicious = any(kw in url.lower() for kw in _SUSPICIOUS_KEYWORDS)

    # Risk calculation
    score = 0.0
    reasons: List[str] = []

    if not is_https:
        score += 15
        reasons.append("URL does not use HTTPS")
    if has_ip:
        score += 25
        reasons.append("URL contains a raw IP address")
    if is_shortened:
        score += 15
        reasons.append("URL uses a shortener service")
    if is_punycode:
        score += 15
        reasons.append("URL uses Punycode encoding")
    if has_suspicious:
        score += 10
        reasons.append("URL contains suspicious keywords")
    if url_length > 100:
        score += 10
        reasons.append(f"URL is unusually long ({url_length} chars)")
    if subdomain_count > 3:
        score += 10
        reasons.append(f"Excessive subdomains ({subdomain_count})")

    score = min(score, 100)
    if score >= 60:
        risk_level = "high"
    elif score >= 30:
        risk_level = "suspicious"
    else:
        risk_level = "low"

    return {
        "url": url,
        "domain": domain_registered,
        "tld": tld,
        "is_https": is_https,
        "url_length": url_length,
        "num_subdomains": subdomain_count,
        "has_ip_address": has_ip,
        "is_shortened": is_shortened,
        "is_punycode": is_punycode,
        "has_suspicious_keywords": has_suspicious,
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons,
        "reputation_status": "unknown",
    }


@router.post("/scan", response_model=URLScanResponse)
def scan_url(request: URLScanRequest, db: Session = Depends(get_db)):
    """Scan a URL for malicious indicators."""
    now = datetime.now(timezone.utc)

    if HAS_URL_ANALYZER:
        try:
            result = external_analyze_url(request.url)
        except Exception:
            result = _basic_url_analysis(request.url)
    else:
        result = _basic_url_analysis(request.url)

    scan = URLScan(
        url=result["url"],
        domain=result.get("domain", ""),
        tld=result.get("tld", ""),
        is_https=result.get("is_https", False),
        url_length=result.get("url_length", 0),
        num_subdomains=result.get("num_subdomains", 0),
        has_ip_address=result.get("has_ip_address", False),
        is_shortened=result.get("is_shortened", False),
        is_punycode=result.get("is_punycode", False),
        has_suspicious_keywords=result.get("has_suspicious_keywords", False),
        reputation_status=result.get("reputation_status", "unknown"),
        risk_score=result.get("risk_score", 0),
        risk_level=result.get("risk_level", "low"),
        reasons=json.dumps(result.get("reasons", [])),
        source="manual",
    )
    db.add(scan)

    if result.get("risk_level") == "high":
        create_alert(
            db,
            alert_type="malicious_url",
            severity="high",
            title=f"Malicious URL detected: {result.get('domain', request.url)}",
            description=f"Risk score: {result.get('risk_score')}. Reasons: {', '.join(result.get('reasons', []))}",
            source_module="url_scanner",
        )

    history = ScanHistory(
        scan_type="url",
        target=request.url,
        status="completed",
        result_summary=json.dumps({"risk_score": result["risk_score"], "risk_level": result["risk_level"]}),
        started_at=now,
        completed_at=datetime.now(timezone.utc),
    )
    db.add(history)
    db.commit()
    db.refresh(scan)

    logger.info(
        "URL scanned",
        extra={"event_type": "url_scan", "scan_id": str(scan.id), "risk_level": result["risk_level"]},
    )

    return URLScanResponse(
        id=scan.id,
        url=scan.url,
        domain=scan.domain or "",
        is_https=scan.is_https or False,
        risk_score=scan.risk_score or 0,
        risk_level=scan.risk_level or "low",
        reasons=result.get("reasons", []),
        reputation_status=scan.reputation_status or "unknown",
        scanned_at=scan.scanned_at.isoformat() if scan.scanned_at else now.isoformat(),
    )


@router.get("/", response_model=List[URLScanResponse])
def list_url_scans(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """List URL scans with pagination."""
    scans = db.query(URLScan).order_by(URLScan.scanned_at.desc()).offset(skip).limit(limit).all()
    results = []
    for s in scans:
        reasons = []
        if s.reasons:
            try:
                reasons = json.loads(s.reasons)
            except (json.JSONDecodeError, TypeError):
                pass
        results.append(
            URLScanResponse(
                id=s.id,
                url=s.url or "",
                domain=s.domain or "",
                is_https=s.is_https or False,
                risk_score=s.risk_score or 0,
                risk_level=s.risk_level or "low",
                reasons=reasons,
                reputation_status=s.reputation_status or "unknown",
                scanned_at=s.scanned_at.isoformat() if s.scanned_at else "",
            )
        )
    return results


@router.get("/{scan_id}", response_model=URLScanResponse)
def get_url_scan(scan_id: int, db: Session = Depends(get_db)):
    """Get a single URL scan result."""
    scan = db.query(URLScan).filter(URLScan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="URL scan not found")
    reasons = []
    if scan.reasons:
        try:
            reasons = json.loads(scan.reasons)
        except (json.JSONDecodeError, TypeError):
            pass
    return URLScanResponse(
        id=scan.id,
        url=scan.url or "",
        domain=scan.domain or "",
        is_https=scan.is_https or False,
        risk_score=scan.risk_score or 0,
        risk_level=scan.risk_level or "low",
        reasons=reasons,
        reputation_status=scan.reputation_status or "unknown",
        scanned_at=scan.scanned_at.isoformat() if scan.scanned_at else "",
    )
