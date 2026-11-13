"""Email message parsing and content extraction for SentinelAI."""

from __future__ import annotations

import email
import re
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Union

from bs4 import BeautifulSoup

from url_security.url_extractor import extract_all_urls


def _strip_html(html_content: str) -> str:
    """Extract plain readable text from HTML markup safely."""
    if not html_content:
        return ""
    try:
        soup = BeautifulSoup(html_content, "html.parser")
        # Remove script and style elements
        for element in soup(["script", "style", "head", "meta"]):
            element.decompose()
        return soup.get_text(separator=" ", strip=True)
    except Exception:
        # Fallback to regex removal if parser fails
        return re.sub(r"<[^>]+>", " ", html_content).strip()


def parse_email_content(raw_data: Union[str, bytes, dict, EmailMessage]) -> Dict[str, Any]:
    """Parse raw email string, bytes, dict, or EmailMessage object into a structured dict.

    Returns:
        Dict containing:
        - sender, receiver, subject, date, message_id, thread_id
        - body_text, body_html
        - headers (list of {name, value})
        - raw_headers (string)
        - attachments (list of {filename, content_type, size})
        - embedded_urls (list of URLs extracted from body and HTML links)
    """
    if isinstance(raw_data, dict):
        # Already pre-extracted or submitted via REST API
        sender = raw_data.get("sender") or raw_data.get("from") or "unknown@unknown.local"
        receiver = raw_data.get("receiver") or raw_data.get("to") or ""
        subject = raw_data.get("subject") or "(No Subject)"
        date_val = raw_data.get("date") or datetime.now(timezone.utc).isoformat()
        body_text = raw_data.get("body") or raw_data.get("body_text") or ""
        body_html = raw_data.get("body_html") or ""
        raw_headers = raw_data.get("raw_headers") or ""
        message_id = raw_data.get("message_id") or ""
        thread_id = raw_data.get("thread_id") or ""
        attachments = raw_data.get("attachments") or []

        if body_html and not body_text:
            body_text = _strip_html(body_html)

        embedded_urls = extract_all_urls(text=body_text, html=body_html)

        return {
            "sender": sender,
            "receiver": receiver,
            "subject": subject,
            "date": date_val,
            "message_id": message_id,
            "thread_id": thread_id,
            "body_text": body_text,
            "body_html": body_html,
            "raw_headers": raw_headers,
            "headers": [],
            "attachments": attachments,
            "embedded_urls": embedded_urls,
        }

    # RFC822 string or bytes
    if isinstance(raw_data, bytes):
        msg = email.message_from_bytes(raw_data, policy=policy.default)
    elif isinstance(raw_data, str):
        msg = email.message_from_string(raw_data, policy=policy.default)
    else:
        msg = raw_data

    sender = msg.get("From", "unknown@unknown.local")
    receiver = msg.get("To", "")
    subject = msg.get("Subject", "(No Subject)")
    message_id = msg.get("Message-ID", "").strip("<>")

    # Date parsing
    date_header = msg.get("Date")
    date_str = None
    if date_header:
        try:
            parsed_dt = parsedate_to_datetime(date_header)
            date_str = parsed_dt.isoformat()
        except Exception:
            date_str = date_header

    # Header extraction
    headers_list = []
    header_lines = []
    for header_name, header_val in msg.items():
        headers_list.append({"name": str(header_name), "value": str(header_val)})
        header_lines.append(f"{header_name}: {header_val}")
    raw_headers = "\n".join(header_lines)

    # Body and attachment walking
    body_text_parts = []
    body_html_parts = []
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get("Content-Disposition", ""))
            content_type = part.get_content_type()
            filename = part.get_filename()

            # Check if this part is an attachment
            if "attachment" in content_disposition or filename:
                payload = part.get_payload(decode=True)
                size = len(payload) if payload else 0
                attachments.append({
                    "filename": filename or "unnamed_attachment",
                    "content_type": content_type,
                    "size": size,
                })
            elif content_type == "text/plain":
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or "utf-8"
                        body_text_parts.append(payload.decode(charset, errors="replace"))
                except Exception:
                    pass
            elif content_type == "text/html":
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or "utf-8"
                        body_html_parts.append(payload.decode(charset, errors="replace"))
                except Exception:
                    pass
    else:
        # Single part message
        content_type = msg.get_content_type()
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or "utf-8"
                text_content = payload.decode(charset, errors="replace")
                if content_type == "text/html":
                    body_html_parts.append(text_content)
                else:
                    body_text_parts.append(text_content)
        except Exception:
            body_text_parts.append(str(msg.get_payload()))

    body_text = "\n".join(body_text_parts)
    body_html = "\n".join(body_html_parts)

    if body_html and not body_text:
        body_text = _strip_html(body_html)

    # Extract all URLs embedded in text or HTML
    embedded_urls = extract_all_urls(text=body_text, html=body_html)

    return {
        "sender": sender,
        "receiver": receiver,
        "subject": subject,
        "date": date_str,
        "message_id": message_id,
        "thread_id": "",
        "body_text": body_text,
        "body_html": body_html,
        "raw_headers": raw_headers,
        "headers": headers_list,
        "attachments": attachments,
        "embedded_urls": embedded_urls,
    }
