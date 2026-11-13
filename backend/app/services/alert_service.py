"""Alert management helpers for SentinelAI."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy.orm import Session

from backend.app.models.models import Alert


def create_alert(
    db: Session,
    alert_type: str,
    severity: str,
    title: str,
    description: str,
    source_module: str,
    reference_id: Optional[int] = None,
) -> Alert:
    """Persist a new alert and return the ORM instance."""
    alert = Alert(
        alert_type=alert_type,
        severity=severity,
        title=title,
        description=description,
        source_module=source_module,
        reference_id=reference_id,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def get_alerts(
    db: Session,
    limit: int = 50,
    unread_only: bool = False,
) -> List[Alert]:
    """Fetch recent alerts, optionally only unread ones."""
    query = db.query(Alert)
    if unread_only:
        query = query.filter(Alert.is_read == False)  # noqa: E712
    return query.order_by(Alert.created_at.desc()).limit(limit).all()


def mark_read(db: Session, alert_id: int) -> Optional[Alert]:
    """Mark a single alert as read; return it or None if not found."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert:
        alert.is_read = True
        db.commit()
        db.refresh(alert)
    return alert
