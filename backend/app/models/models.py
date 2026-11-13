"""SQLAlchemy ORM models for SentinelAI."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from backend.app.database import Base


class Email(Base):
    __tablename__ = "emails"

    id = Column(Integer, primary_key=True, index=True)
    message_id = Column(String(255), unique=True, index=True)
    thread_id = Column(String(255), nullable=True)
    sender = Column(String(255), nullable=False)
    receiver = Column(String(255), nullable=True)
    subject = Column(String(500), nullable=True)
    date = Column(DateTime, nullable=True)
    body_text = Column(Text, nullable=True)
    body_html = Column(Text, nullable=True)
    raw_headers = Column(Text, nullable=True)
    is_phishing = Column(Boolean, default=False)
    is_spam = Column(Boolean, default=False)
    risk_score = Column(Float, default=0.0)
    scanned_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=func.now())

    headers = relationship("EmailHeader", back_populates="email", cascade="all, delete-orphan")
    predictions = relationship("MLPrediction", back_populates="email", cascade="all, delete-orphan")


class EmailHeader(Base):
    __tablename__ = "email_headers"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    header_name = Column(String(255), nullable=False)
    header_value = Column(Text, nullable=True)
    is_suspicious = Column(Boolean, default=False)
    analysis_notes = Column(Text, nullable=True)

    email = relationship("Email", back_populates="headers")


class URLScan(Base):
    __tablename__ = "url_scans"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(Text, nullable=False)
    domain = Column(String(255), nullable=True)
    tld = Column(String(63), nullable=True)
    is_https = Column(Boolean, default=False)
    url_length = Column(Integer, default=0)
    num_subdomains = Column(Integer, default=0)
    has_ip_address = Column(Boolean, default=False)
    is_shortened = Column(Boolean, default=False)
    is_punycode = Column(Boolean, default=False)
    has_suspicious_keywords = Column(Boolean, default=False)
    reputation_status = Column(String(50), default="unknown")
    risk_score = Column(Float, default=0.0)
    risk_level = Column(String(20), default="low")
    reasons = Column(Text, nullable=True)  # JSON string
    scanned_at = Column(DateTime, default=func.now())
    source = Column(String(50), default="manual")


class MLPrediction(Base):
    __tablename__ = "ml_predictions"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=True)
    model_name = Column(String(100), nullable=True)
    prediction = Column(String(50), nullable=True)
    confidence = Column(Float, default=0.0)
    features = Column(Text, nullable=True)
    created_at = Column(DateTime, default=func.now())

    email = relationship("Email", back_populates="predictions")


class NetworkEvent(Base):
    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(45), nullable=True)
    dest_ip = Column(String(45), nullable=True)
    source_port = Column(Integer, nullable=True)
    dest_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)
    packet_count = Column(Integer, default=1)
    dns_query = Column(String(255), nullable=True)
    is_suspicious = Column(Boolean, default=False)
    details = Column(Text, nullable=True)
    captured_at = Column(DateTime, default=func.now())


class WebsiteAssessment(Base):
    __tablename__ = "website_assessments"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(Text, nullable=False)
    domain = Column(String(255), nullable=True)
    has_login_form = Column(Boolean, default=False)
    has_external_form_action = Column(Boolean, default=False)
    brand_similarity = Column(Text, nullable=True)
    typosquatting_score = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0)
    risk_level = Column(String(20), default="low")
    reasons = Column(Text, nullable=True)
    scanned_at = Column(DateTime, default=func.now())


class VulnerabilityFinding(Base):
    __tablename__ = "vulnerability_findings"

    id = Column(Integer, primary_key=True, index=True)
    target_url = Column(Text, nullable=False)
    finding_type = Column(String(100), nullable=True)
    severity = Column(String(20), nullable=True)
    description = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    scanned_at = Column(DateTime, default=func.now())


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_type = Column(String(50), nullable=False)
    severity = Column(String(20), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    source_module = Column(String(50), nullable=True)
    reference_id = Column(Integer, nullable=True)
    is_read = Column(Boolean, default=False)
    created_at = Column(DateTime, default=func.now())


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)
    scan_type = Column(String(50), nullable=False)
    target = Column(Text, nullable=True)
    status = Column(String(20), nullable=False)
    result_summary = Column(Text, nullable=True)
    started_at = Column(DateTime, default=func.now())
    completed_at = Column(DateTime, nullable=True)
