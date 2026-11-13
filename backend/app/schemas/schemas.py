"""Pydantic v2 request / response schemas for SentinelAI."""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict


# ── Health ────────────────────────────────────────────────────────────────────

class HealthCheckResponse(BaseModel):
    status: str
    version: str
    database: str
    timestamp: str


# ── Email ─────────────────────────────────────────────────────────────────────

class EmailBase(BaseModel):
    sender: str
    receiver: Optional[str] = None
    subject: str
    body: str = ""
    raw_headers: Optional[str] = None


class EmailScanRequest(EmailBase):
    pass


class EmailScanResponse(BaseModel):
    id: int
    message_id: str
    sender: str
    subject: str
    is_phishing: bool
    is_spam: bool
    risk_score: float
    risk_level: str
    reasons: List[str]
    scanned_at: str

    model_config = ConfigDict(from_attributes=True)


# ── URL ───────────────────────────────────────────────────────────────────────

class URLScanRequest(BaseModel):
    url: str


class URLScanResponse(BaseModel):
    id: int
    url: str
    domain: str
    is_https: bool
    risk_score: float
    risk_level: str
    reasons: List[str]
    reputation_status: str
    scanned_at: str

    model_config = ConfigDict(from_attributes=True)


# ── Header ────────────────────────────────────────────────────────────────────

class HeaderAnalysisRequest(BaseModel):
    raw_headers: str


class HeaderAnalysisResponse(BaseModel):
    headers: List[dict]
    spf_result: str
    dkim_result: str
    dmarc_result: str
    anomalies: List[str]
    risk_score: float
    risk_level: str


# ── Risk ──────────────────────────────────────────────────────────────────────

class RiskScoreResponse(BaseModel):
    score: float
    level: str
    reasons: List[str]
    evidence: dict
    checks_completed: List[str]
    checks_unavailable: List[str]


# ── Website ───────────────────────────────────────────────────────────────────

class WebsiteAnalysisRequest(BaseModel):
    url: str


class WebsiteAnalysisResponse(BaseModel):
    id: int
    url: str
    domain: str
    risk_score: float
    risk_level: str
    has_login_form: bool
    has_external_form_action: bool
    typosquatting_score: float
    reasons: List[str]
    scanned_at: str

    model_config = ConfigDict(from_attributes=True)


# ── Vulnerability ─────────────────────────────────────────────────────────────

class VulnScanRequest(BaseModel):
    target_url: str
    check_sql_injection: bool = True


class VulnScanResponse(BaseModel):
    target_url: str
    findings: List[dict]
    risk_level: str
    scanned_at: str


# ── Dashboard ─────────────────────────────────────────────────────────────────

class DashboardStats(BaseModel):
    total_emails_scanned: int
    phishing_detected: int
    spam_detected: int
    malicious_urls: int
    suspicious_websites: int
    auth_failures: int
    network_anomalies: int
    vuln_findings: int
    recent_alerts: List[dict]
    risk_distribution: dict


# ── Alert ─────────────────────────────────────────────────────────────────────

class AlertResponse(BaseModel):
    id: int
    alert_type: str
    severity: str
    title: str
    description: str
    source_module: str
    is_read: bool
    created_at: str

    model_config = ConfigDict(from_attributes=True)


# ── Scan History ──────────────────────────────────────────────────────────────

class ScanHistoryResponse(BaseModel):
    id: int
    scan_type: str
    target: str
    status: str
    result_summary: Optional[Dict] = None
    started_at: str
    completed_at: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


# ── Gmail ─────────────────────────────────────────────────────────────────────

class GmailAuthResponse(BaseModel):
    auth_url: str


class GmailStatusResponse(BaseModel):
    authenticated: bool
    email: Optional[str] = None
    last_fetch: Optional[str] = None
