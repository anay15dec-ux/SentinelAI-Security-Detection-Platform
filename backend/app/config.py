"""SentinelAI application configuration loaded from environment variables."""

from __future__ import annotations

import os
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Central configuration – values come from .env at the project root."""

    # Application
    APP_NAME: str = "SentinelAI"
    APP_ENV: str = "development"
    APP_DEBUG: bool = True
    APP_HOST: str = "0.0.0.0"
    APP_PORT: int = 8010
    SECRET_KEY: str = "change-me"

    # Database
    DATABASE_URL: str = "sqlite:///./database/sentinel.db"

    # Gmail OAuth 2.0 & Integration Toggle
    GMAIL_ENABLED: bool = False
    GMAIL_CLIENT_ID: str = ""
    GMAIL_CLIENT_SECRET: str = ""
    GMAIL_REDIRECT_URI: str = "http://localhost:8010/api/gmail/callback"
    GMAIL_SCOPES: str = "https://www.googleapis.com/auth/gmail.readonly"
    GMAIL_POLL_INTERVAL_SECONDS: int = 300

    # Google Safe Browsing
    GOOGLE_SAFE_BROWSING_API_KEY: str = ""

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173"
    cors_origins_list: List[str] = []

    # Network Monitoring
    NETWORK_INTERFACE: str = "eth0"
    PCAP_OUTPUT_DIR: str = "./logs"

    # Vulnerability Scanner
    VULN_SCAN_ALLOWED_HOSTS: str = "localhost,127.0.0.1"
    vuln_scan_allowed_hosts_list: List[str] = []
    VULN_SCAN_RATE_LIMIT: int = 10
    VULN_SCAN_TIMEOUT: int = 10

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FILE: str = "./logs/sentinel.log"

    @field_validator("cors_origins_list", mode="before")
    @classmethod
    def _parse_cors(cls, v: object, info) -> List[str]:  # noqa: N805
        raw = info.data.get("CORS_ORIGINS", "http://localhost:5173")
        if isinstance(raw, str):
            return [o.strip() for o in raw.split(",") if o.strip()]
        return list(raw)

    @field_validator("vuln_scan_allowed_hosts_list", mode="before")
    @classmethod
    def _parse_vuln_hosts(cls, v: object, info) -> List[str]:  # noqa: N805
        raw = info.data.get("VULN_SCAN_ALLOWED_HOSTS", "localhost,127.0.0.1")
        if isinstance(raw, str):
            return [h.strip() for h in raw.split(",") if h.strip()]
        return list(raw)

    model_config = {
        "env_file": os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            ".env",
        ),
        "env_file_encoding": "utf-8",
        "extra": "ignore",
    }


settings = Settings()
