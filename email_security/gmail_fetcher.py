"""Gmail API message fetcher and mailbox scanner for SentinelAI."""

from __future__ import annotations

import base64
import os
from typing import Any, Dict, List, Optional, Set

from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from email_security.email_parser import parse_email_content
from email_security.gmail_auth import GmailAuth

SEEN_CACHE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "database",
    "scanned_message_ids.txt",
)


class GmailFetcher:
    """Fetches and parses messages from an authorized Gmail account."""

    def __init__(self, auth: Optional[GmailAuth] = None, client_id: str = "", client_secret: str = ""):
        self.auth = auth or GmailAuth()
        self.client_id = client_id
        self.client_secret = client_secret
        self.service = None
        self.seen_cache_path = SEEN_CACHE_PATH
        self.seen_ids = self._load_seen_ids()

    def _load_seen_ids(self) -> Set[str]:
        """Load already scanned Gmail message IDs from cache."""
        if os.path.exists(self.seen_cache_path):
            try:
                with open(self.seen_cache_path, "r", encoding="utf-8") as f:
                    return set(line.strip() for line in f if line.strip())
            except Exception:
                pass
        return set()

    def _mark_as_seen(self, message_id: str) -> None:
        """Record message ID to prevent duplicate analysis."""
        self.seen_ids.add(message_id)
        os.makedirs(os.path.dirname(self.seen_cache_path), exist_ok=True)
        try:
            with open(self.seen_cache_path, "a", encoding="utf-8") as f:
                f.write(f"{message_id}\n")
        except Exception:
            pass

    def connect(self) -> bool:
        """Initialize Google API client using loaded OAuth credentials."""
        try:
            from backend.app.config import settings
            if not getattr(settings, "GMAIL_ENABLED", False):
                raise PermissionError(
                    "Gmail integration is temporarily disabled for privacy. No Gmail API calls are permitted."
                )
        except ImportError:
            pass

        creds = self.auth.load_credentials(client_id=self.client_id, client_secret=self.client_secret)
        if not creds:
            raise PermissionError(
                "No valid Gmail OAuth credentials found. Please authenticate via the Gmail Integration page."
            )

        self.service = build("gmail", "v1", credentials=creds)
        return True

    def fetch_recent_emails(self, max_results: int = 10, skip_seen: bool = True) -> List[Dict[str, Any]]:
        """Fetch and parse recent emails from the authenticated user's inbox."""
        try:
            from backend.app.config import settings
            if not getattr(settings, "GMAIL_ENABLED", False):
                return []
        except ImportError:
            pass

        if not self.service:
            self.connect()

        try:
            response = self.service.users().messages().list(
                userId="me",
                maxResults=max_results,
                q="in:inbox",
            ).execute()
        except HttpError as e:
            raise RuntimeError(f"Gmail API error while listing messages: {e}")

        messages_summary = response.get("messages", [])
        parsed_emails = []

        for item in messages_summary:
            msg_id = item["id"]
            if skip_seen and msg_id in self.seen_ids:
                continue

            try:
                parsed = self.fetch_email_by_id(msg_id)
                parsed_emails.append(parsed)
                self._mark_as_seen(msg_id)
            except Exception as e:
                # Log error and continue to next message
                continue

        return parsed_emails

    def fetch_email_by_id(self, message_id: str) -> Dict[str, Any]:
        """Fetch a specific email by Gmail message ID and parse into standard format."""
        if not self.service:
            self.connect()

        msg = self.service.users().messages().get(
            userId="me",
            id=message_id,
            format="raw",
        ).execute()

        raw_bytes = base64.urlsafe_b64decode(msg["raw"].encode("ASCII"))
        parsed = parse_email_content(raw_bytes)
        parsed["gmail_id"] = message_id
        parsed["thread_id"] = msg.get("threadId", "")
        return parsed

    def get_account_profile(self) -> Dict[str, Any]:
        """Retrieve authenticated account email and message count statistics."""
        try:
            from backend.app.config import settings
            if not getattr(settings, "GMAIL_ENABLED", False):
                return {}
        except ImportError:
            pass

        if not self.service:
            self.connect()

        profile = self.service.users().getProfile(userId="me").execute()
        return {
            "emailAddress": profile.get("emailAddress"),
            "messagesTotal": profile.get("messagesTotal"),
            "threadsTotal": profile.get("threadsTotal"),
        }
