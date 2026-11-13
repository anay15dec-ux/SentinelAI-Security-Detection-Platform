"""Structured JSON logging for SentinelAI."""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone


class StructuredFormatter(logging.Formatter):
    """Outputs each log record as a single JSON line."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "module": record.name,
            "level": record.levelname,
            "event_type": getattr(record, "event_type", "general"),
            "message": sanitize_log_message(record.getMessage()),
            "scan_id": getattr(record, "scan_id", None),
            "risk_level": getattr(record, "risk_level", None),
        }
        if record.exc_info and record.exc_info[1]:
            log_entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_entry, default=str)


# Patterns that look like secrets / tokens
_SECRET_PATTERNS = [
    re.compile(r"(password|passwd|secret|token|api_key|apikey|access_key|auth)\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
]


def sanitize_log_message(message: str) -> str:
    """Strip potential secrets from a log message."""
    for pattern in _SECRET_PATTERNS:
        message = pattern.sub(lambda m: m.group().split("=")[0] + "=***REDACTED***" if "=" in m.group() else "***REDACTED***", message)
    return message


def get_logger(module_name: str) -> logging.Logger:
    """Return a configured logger for *module_name*."""
    logger = logging.getLogger(module_name)

    if logger.handlers:
        return logger  # already set up

    logger.setLevel(os.getenv("LOG_LEVEL", "INFO").upper())
    formatter = StructuredFormatter()

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    # File handler – create log directory if needed
    log_file = os.getenv("LOG_FILE", "./logs/sentinel.log")
    log_dir = os.path.dirname(log_file)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    try:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        logger.warning("Could not create file handler for %s", log_file)

    logger.propagate = False
    return logger
