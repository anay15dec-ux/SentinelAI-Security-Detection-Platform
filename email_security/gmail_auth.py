"""Gmail OAuth 2.0 authentication service for SentinelAI."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional
from urllib.parse import urlencode

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials

TOKEN_STORAGE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "database",
    "gmail_tokens.json",
)

DEFAULT_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"


class GmailAuth:
    """Manages Google OAuth 2.0 authorization and token persistence."""

    def __init__(self, token_path: Optional[str] = None):
        self.token_path = token_path or TOKEN_STORAGE_PATH

    def get_auth_url(
        self,
        client_id: str,
        redirect_uri: str,
        scopes: Optional[str] = None,
        state: str = "sentinel_oauth_state",
    ) -> str:
        """Construct the Google OAuth 2.0 consent screen URL."""
        try:
            from backend.app.config import settings
            if not getattr(settings, "GMAIL_ENABLED", False):
                raise PermissionError("Gmail integration is temporarily disabled for privacy.")
        except ImportError:
            pass

        client_id = (client_id or "").strip()
        redirect_uri = (redirect_uri or "").strip()
        if not client_id:
            raise ValueError("GMAIL_CLIENT_ID is not configured in environment variables.")

        scope_str = scopes or DEFAULT_SCOPE

        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": scope_str,
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
        }
        return f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"

    def handle_callback(
        self,
        code: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
    ) -> Dict[str, Any]:
        """Exchange the authorization code for access and refresh tokens."""
        try:
            from backend.app.config import settings
            if not getattr(settings, "GMAIL_ENABLED", False):
                raise PermissionError("Gmail integration is temporarily disabled for privacy.")
        except ImportError:
            pass

        client_id = (client_id or "").strip()
        client_secret = (client_secret or "").strip()
        redirect_uri = (redirect_uri or "").strip()
        code = (code or "").strip()

        if not client_id or not client_secret:
            raise ValueError("Google OAuth client_id and client_secret are required.")

        import requests
        try:
            import certifi
            ca_bundle = certifi.where()
        except ImportError:
            ca_bundle = True

        token_url = "https://oauth2.googleapis.com/token"
        data = {
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }

        response = requests.post(token_url, data=data, timeout=15, verify=ca_bundle)
        if response.status_code != 200:
            raise RuntimeError(f"OAuth token exchange failed ({response.status_code}): {response.text}")

        token_data = response.json()
        self.save_credentials(token_data)
        return token_data

    def save_credentials(self, token_data: Dict[str, Any]) -> None:
        """Persist OAuth tokens securely to disk."""
        os.makedirs(os.path.dirname(self.token_path), exist_ok=True)
        with open(self.token_path, "w", encoding="utf-8") as f:
            json.dump(token_data, f, indent=2)

    def load_credentials(self, client_id: str = "", client_secret: str = "") -> Optional[Credentials]:
        """Load stored credentials and refresh token if expired."""
        try:
            from backend.app.config import settings
            if not getattr(settings, "GMAIL_ENABLED", False):
                return None
        except ImportError:
            pass

        if not os.path.exists(self.token_path):
            return None

        try:
            with open(self.token_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            creds = Credentials(
                token=data.get("access_token"),
                refresh_token=data.get("refresh_token"),
                token_uri="https://oauth2.googleapis.com/token",
                client_id=client_id or data.get("client_id"),
                client_secret=client_secret or data.get("client_secret"),
                scopes=[DEFAULT_SCOPE],
            )

            if creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
                # Update saved access token
                data["access_token"] = creds.token
                self.save_credentials(data)

            return creds
        except Exception:
            return None

    def is_authenticated(self) -> bool:
        """Check if valid credentials exist on disk."""
        try:
            from backend.app.config import settings
            if not getattr(settings, "GMAIL_ENABLED", False):
                return False
        except ImportError:
            pass
        return os.path.exists(self.token_path)

    def revoke_credentials(self) -> bool:
        """Delete stored OAuth tokens."""
        if os.path.exists(self.token_path):
            os.remove(self.token_path)
            return True
        return False
