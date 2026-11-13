"""Network monitoring endpoints."""

from __future__ import annotations

import os
import signal
import sys
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.config import settings
from backend.app.database import get_db
from backend.app.models.models import NetworkEvent
from backend.app.utils.logger import get_logger
from network_monitor.network_analyzer import NetworkAnalyzer

logger = get_logger(__name__)
router = APIRouter(prefix="/network", tags=["Network Monitor"])

_PID_FILE = os.path.join(settings.PCAP_OUTPUT_DIR, "capture.pid")
network_analyzer = NetworkAnalyzer(pcap_dir=settings.PCAP_OUTPUT_DIR)


def _is_capture_running() -> bool:
    """Check whether a capture process is alive via PID file."""
    if not os.path.exists(_PID_FILE):
        return False
    try:
        with open(_PID_FILE) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


@router.get("/status")
def network_status():
    """Return current network monitoring status."""
    running = _is_capture_running()
    latest_pcap = network_analyzer.find_latest_pcap()
    return {
        "status": "running" if running else "stopped",
        "is_capturing": running,
        "running": running,
        "interface": settings.NETWORK_INTERFACE,
        "pcap_dir": settings.PCAP_OUTPUT_DIR,
        "latest_pcap": os.path.basename(latest_pcap) if latest_pcap else None,
    }


@router.get("/events")
def list_events(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    suspicious_only: bool = Query(False),
    db: Session = Depends(get_db),
):
    """List captured network events stored in the database."""
    query = db.query(NetworkEvent)
    if suspicious_only:
        query = query.filter(NetworkEvent.is_suspicious == True)  # noqa: E712
    events = query.order_by(NetworkEvent.captured_at.desc()).offset(skip).limit(limit).all()
    return [
        {
            "id": e.id,
            "source_ip": e.source_ip,
            "dest_ip": e.dest_ip,
            "source_port": e.source_port,
            "dest_port": e.dest_port,
            "protocol": e.protocol,
            "packet_count": e.packet_count,
            "dns_query": e.dns_query,
            "is_suspicious": e.is_suspicious,
            "details": e.details,
            "captured_at": e.captured_at.isoformat() if e.captured_at else None,
        }
        for e in events
    ]


@router.get("/analysis")
def get_network_analysis():
    """Run automated packet and DNS analysis on the latest capture file."""
    return network_analyzer.analyze()


@router.post("/start")
def start_capture():
    """Start network packet capture (requires elevated privileges)."""
    if _is_capture_running():
        return {"status": "already_running", "message": "Network capture is already running."}

    return {
        "status": "error",
        "message": (
            "Network raw socket capture requires elevated OS privileges (root/sudo). "
            "Please execute the capture script directly from your terminal: "
            f"sudo bash network_monitor/capture.sh {settings.NETWORK_INTERFACE} {settings.PCAP_OUTPUT_DIR} 60"
        ),
    }


@router.post("/stop")
def stop_capture():
    """Stop active packet capture process."""
    if not os.path.exists(_PID_FILE):
        return {"status": "not_running", "message": "No active capture process detected."}

    try:
        with open(_PID_FILE) as f:
            pid = int(f.read().strip())
        os.kill(pid, signal.SIGTERM)
        os.remove(_PID_FILE)
        return {"status": "stopped", "message": f"Capture process {pid} terminated."}
    except ProcessLookupError:
        os.remove(_PID_FILE)
        return {"status": "cleaned", "message": "Stale PID file removed; process was not alive."}
    except PermissionError:
        raise HTTPException(
            status_code=403,
            detail="Permission denied to terminate root capture process. Use 'sudo kill <pid>' from terminal.",
        )
