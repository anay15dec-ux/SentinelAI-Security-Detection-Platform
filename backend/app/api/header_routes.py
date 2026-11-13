"""Email header analysis endpoints."""

from __future__ import annotations

import re
import sys
import os
from typing import List

from fastapi import APIRouter

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.schemas.schemas import HeaderAnalysisRequest, HeaderAnalysisResponse
from backend.app.utils.logger import get_logger

try:
    from email_security.header_analyzer import HeaderAnalyzer  # type: ignore
    HAS_HEADER_ANALYZER = True
except ImportError:
    HAS_HEADER_ANALYZER = False

logger = get_logger(__name__)
router = APIRouter(prefix="/headers", tags=["Header Analyzer"])


def _parse_headers(raw: str) -> List[dict]:
    """Parse raw email headers into a list of {name, value} dicts."""
    headers: List[dict] = []
    current_name = ""
    current_value = ""

    for line in raw.splitlines():
        if not line:
            continue
        # Continuation line (starts with whitespace)
        if line[0] in (" ", "\t") and current_name:
            current_value += " " + line.strip()
            continue
        # Save previous header
        if current_name:
            headers.append({"name": current_name, "value": current_value})
        # New header
        if ":" in line:
            current_name, _, current_value = line.partition(":")
            current_name = current_name.strip()
            current_value = current_value.strip()
        else:
            current_name = line.strip()
            current_value = ""

    if current_name:
        headers.append({"name": current_name, "value": current_value})

    return headers


def _extract_auth_result(headers: List[dict], protocol: str) -> str:
    """Extract SPF / DKIM / DMARC result from Authentication-Results header."""
    for h in headers:
        if h["name"].lower() == "authentication-results":
            val = h["value"].lower()
            pattern = rf"{protocol}\s*=\s*(\w+)"
            match = re.search(pattern, val)
            if match:
                return match.group(1)
    return "none"


def _detect_anomalies(headers: List[dict]) -> List[str]:
    """Heuristic anomaly detection on parsed headers."""
    anomalies: List[str] = []
    header_map: dict[str, str] = {}
    for h in headers:
        header_map[h["name"].lower()] = h["value"]

    # From / Reply-To mismatch
    from_addr = header_map.get("from", "")
    reply_to = header_map.get("reply-to", "")
    if from_addr and reply_to:
        from_domain = from_addr.split("@")[-1].strip(">").strip() if "@" in from_addr else ""
        reply_domain = reply_to.split("@")[-1].strip(">").strip() if "@" in reply_to else ""
        if from_domain and reply_domain and from_domain.lower() != reply_domain.lower():
            anomalies.append(f"From domain ({from_domain}) differs from Reply-To domain ({reply_domain})")

    # Return-Path mismatch
    return_path = header_map.get("return-path", "")
    if from_addr and return_path:
        rp_domain = return_path.split("@")[-1].strip(">").strip() if "@" in return_path else ""
        from_domain = from_addr.split("@")[-1].strip(">").strip() if "@" in from_addr else ""
        if rp_domain and from_domain and rp_domain.lower() != from_domain.lower():
            anomalies.append(f"Return-Path domain ({rp_domain}) differs from From domain ({from_domain})")

    # Multiple Received headers with very different domains (simplified)
    received_count = sum(1 for h in headers if h["name"].lower() == "received")
    if received_count > 8:
        anomalies.append(f"Unusually many Received headers ({received_count})")

    # X-Mailer spoofing hints
    x_mailer = header_map.get("x-mailer", "")
    if x_mailer and any(kw in x_mailer.lower() for kw in ("mass", "bulk", "mailer")):
        anomalies.append(f"Suspicious X-Mailer: {x_mailer}")

    return anomalies


@router.post("/analyze", response_model=HeaderAnalysisResponse)
def analyze_headers(request: HeaderAnalysisRequest):
    """Analyze raw email headers for authentication and anomalies."""
    if HAS_HEADER_ANALYZER:
        try:
            analyzer = HeaderAnalyzer()
            result = analyzer.analyze(request.raw_headers)
            return HeaderAnalysisResponse(
                headers=result.get("headers", []),
                spf_result=result.get("spf_result", "none"),
                dkim_result=result.get("dkim_result", "none"),
                dmarc_result=result.get("dmarc_result", "none"),
                anomalies=result.get("anomalies", []),
                risk_score=result.get("risk_score", 0.0),
                risk_level=result.get("risk_level", "low"),
            )
        except Exception as e:
            logger.warning(f"External header analyzer failed: {e}")

    headers = _parse_headers(request.raw_headers)
    spf = _extract_auth_result(headers, "spf")
    dkim = _extract_auth_result(headers, "dkim")
    dmarc = _extract_auth_result(headers, "dmarc")
    anomalies = _detect_anomalies(headers)

    # Risk scoring
    score = 0.0
    for proto_result in (spf, dkim, dmarc):
        if proto_result in ("fail", "softfail", "none"):
            score += 20
    score += min(len(anomalies) * 15, 40)
    score = min(score, 100)

    if score >= 60:
        risk_level = "high"
    elif score >= 30:
        risk_level = "suspicious"
    else:
        risk_level = "low"

    logger.info(
        "Headers analyzed",
        extra={"event_type": "header_analysis", "risk_level": risk_level},
    )

    return HeaderAnalysisResponse(
        headers=headers,
        spf_result=spf,
        dkim_result=dkim,
        dmarc_result=dmarc,
        anomalies=anomalies,
        risk_score=score,
        risk_level=risk_level,
    )
