"""Gmail OAuth integration endpoints."""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.config import settings
from backend.app.database import get_db
from backend.app.schemas.schemas import GmailAuthResponse, GmailStatusResponse
from backend.app.utils.logger import get_logger
from email_security.gmail_auth import GmailAuth
from email_security.gmail_fetcher import GmailFetcher

logger = get_logger(__name__)
router = APIRouter(prefix="/gmail", tags=["Gmail Integration"])

auth_manager = GmailAuth()


@router.get("/auth", response_model=GmailAuthResponse)
def gmail_auth():
    """Return the OAuth 2.0 authorization URL for Gmail."""
    if not settings.GMAIL_ENABLED:
        raise HTTPException(
            status_code=403,
            detail="Gmail integration is temporarily disabled for privacy.",
        )
    if not settings.GMAIL_CLIENT_ID:
        raise HTTPException(
            status_code=400,
            detail="GMAIL_CLIENT_ID is not configured. Set it in .env to enable Gmail OAuth.",
        )

    try:
        url = auth_manager.get_auth_url(
            client_id=settings.GMAIL_CLIENT_ID,
            redirect_uri=settings.GMAIL_REDIRECT_URI,
            scopes=settings.GMAIL_SCOPES,
        )
        return GmailAuthResponse(auth_url=url)
    except Exception as exc:
        logger.error(f"Failed to generate Gmail auth URL: {exc}")
        raise HTTPException(status_code=500, detail=str(exc))


@router.get("/callback")
def gmail_callback(request: Request, code: str = Query(...), state: Optional[str] = Query(None)):
    """Handle the Google OAuth callback and exchange authorization code for tokens."""
    if not settings.GMAIL_ENABLED:
        raise HTTPException(
            status_code=403,
            detail="Gmail integration is temporarily disabled for privacy.",
        )
    if not settings.GMAIL_CLIENT_ID or not settings.GMAIL_CLIENT_SECRET:
        raise HTTPException(
            status_code=400,
            detail="GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET must be configured in .env.",
        )

    try:
        token_data = auth_manager.handle_callback(
            code=code,
            client_id=settings.GMAIL_CLIENT_ID,
            client_secret=settings.GMAIL_CLIENT_SECRET,
            redirect_uri=settings.GMAIL_REDIRECT_URI,
        )
        logger.info("Gmail OAuth authentication completed successfully.")
        if "text/html" in str(request.headers.get("accept", "")):
            return RedirectResponse(url="http://localhost:5173/gmail?status=connected")
        return {
            "status": "success",
            "message": "Gmail account connected successfully via OAuth 2.0.",
            "token_type": token_data.get("token_type", "Bearer"),
        }
    except Exception as exc:
        logger.error(f"Gmail OAuth token exchange error: {exc}")
        raise HTTPException(status_code=400, detail=f"OAuth exchange failed: {exc}")


@router.post("/fetch")
def gmail_fetch(max_results: int = 10, db: Session = Depends(get_db)):
    """Fetch recent unread/unscanned emails from Gmail and execute security analysis."""
    if not settings.GMAIL_ENABLED:
        raise HTTPException(
            status_code=403,
            detail="Gmail integration is temporarily disabled for privacy. No Gmail API calls are permitted.",
        )
    if not auth_manager.is_authenticated():
        raise HTTPException(
            status_code=401,
            detail="Gmail account is not authenticated. Please complete OAuth via /api/gmail/auth first.",
        )

    fetcher = GmailFetcher(
        auth=auth_manager,
        client_id=settings.GMAIL_CLIENT_ID,
        client_secret=settings.GMAIL_CLIENT_SECRET,
    )

    try:
        emails = fetcher.fetch_recent_emails(max_results=max_results, skip_seen=True)
    except PermissionError as pe:
        raise HTTPException(status_code=401, detail=str(pe))
    except Exception as exc:
        logger.error(f"Error fetching emails from Gmail API: {exc}")
        raise HTTPException(status_code=500, detail=f"Gmail API error: {exc}")

    # Process each fetched email through scan pipeline
    from backend.app.api.email_routes import _scan_and_store_email

    results = []
    for em in emails:
        try:
            scan_res = _scan_and_store_email(
                sender=em.get("sender", "unknown"),
                receiver=em.get("receiver"),
                subject=em.get("subject", ""),
                body=em.get("body_text", ""),
                raw_headers=em.get("raw_headers"),
                message_id=em.get("message_id") or em.get("gmail_id"),
                db=db,
            )
            results.append(scan_res)
        except Exception as scan_err:
            logger.error(f"Error scanning fetched Gmail message: {scan_err}")

    return {
        "status": "success",
        "messages_scanned": len(results),
        "last_fetch": datetime.now(timezone.utc).isoformat(),
        "results": results,
    }


@router.get("/status", response_model=GmailStatusResponse)
def gmail_status():
    """Return Gmail connection and authentication status."""
    if not settings.GMAIL_ENABLED:
        return GmailStatusResponse(
            authenticated=False,
            email=None,
            last_fetch="Disabled for privacy",
        )

    authenticated = auth_manager.is_authenticated()
    email_address = None

    if authenticated:
        try:
            fetcher = GmailFetcher(auth=auth_manager, client_id=settings.GMAIL_CLIENT_ID, client_secret=settings.GMAIL_CLIENT_SECRET)
            profile = fetcher.get_account_profile()
            email_address = profile.get("emailAddress")
        except Exception:
            email_address = "Authorized Account"

    return GmailStatusResponse(
        authenticated=authenticated,
        email=email_address,
        last_fetch=None,
    )
