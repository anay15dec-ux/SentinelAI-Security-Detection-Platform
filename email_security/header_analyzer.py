"""Email header and authentication analyzer (SPF, DKIM, DMARC, Routing) for SentinelAI."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple


class HeaderAnalyzer:
    """Parses email headers and detects spoofing indicators and authentication anomalies."""

    def __init__(self):
        pass

    def analyze(self, raw_headers: str) -> Dict[str, Any]:
        """Analyze raw RFC822 headers.

        Returns:
            Dict containing:
            - headers: List of {name, value}
            - spf_result: 'pass', 'fail', 'softfail', 'neutral', 'none'
            - dkim_result: 'pass', 'fail', 'none'
            - dmarc_result: 'pass', 'fail', 'none'
            - from_address: parsed From address
            - reply_to: parsed Reply-To address
            - return_path: parsed Return-Path address
            - anomalies: List of anomaly explanation strings
            - risk_score: 0 to 100
            - risk_level: 'low', 'suspicious', 'high'
        """
        if not raw_headers or not raw_headers.strip():
            return {
                "headers": [],
                "spf_result": "none",
                "dkim_result": "none",
                "dmarc_result": "none",
                "from_address": "",
                "reply_to": "",
                "return_path": "",
                "anomalies": ["No raw headers provided for analysis"],
                "risk_score": 25.0,
                "risk_level": "low",
            }

        headers_list, headers_map = self._parse_headers(raw_headers)

        from_header = headers_map.get("from", "")
        reply_to = headers_map.get("reply-to", "")
        return_path = headers_map.get("return-path", "")
        auth_results = headers_map.get("authentication-results", "")
        received_headers = [h["value"] for h in headers_list if h["name"].lower() == "received"]
        message_id = headers_map.get("message-id", "")

        from_email, from_domain = self._extract_email_and_domain(from_header)
        reply_email, reply_domain = self._extract_email_and_domain(reply_to)
        return_email, return_domain = self._extract_email_and_domain(return_path)

        # 1. Parse SPF, DKIM, DMARC from Authentication-Results
        spf_result = self._extract_auth_result(auth_results, r"spf=([a-zA-Z]+)")
        dkim_result = self._extract_auth_result(auth_results, r"dkim=([a-zA-Z]+)")
        dmarc_result = self._extract_auth_result(auth_results, r"dmarc=([a-zA-Z]+)")

        anomalies = []
        score_penalty = 0.0

        # 2. Check From vs Reply-To mismatch
        if reply_email and from_email and reply_email.lower() != from_email.lower():
            if reply_domain.lower() != from_domain.lower():
                anomalies.append(
                    f"From domain ({from_domain}) differs from Reply-To domain ({reply_domain}). "
                    "Legitimate organizations rarely route replies to a completely different domain."
                )
                score_penalty += 25.0
            else:
                anomalies.append(
                    f"From mailbox ({from_email}) does not match Reply-To mailbox ({reply_email})."
                )
                score_penalty += 10.0

        # 3. Check From vs Return-Path mismatch (envelope sender mismatch)
        if return_domain and from_domain and return_domain.lower() != from_domain.lower():
            anomalies.append(
                f"Envelope Return-Path domain ({return_domain}) does not match From header domain ({from_domain}). "
                "May indicate third-party mailing service or sender spoofing."
            )
            score_penalty += 15.0

        # 4. SPF validation check
        if spf_result == "fail":
            anomalies.append(
                "SPF verification FAILED: Sending mail server IP is not authorized by the sender's DNS SPF record."
            )
            score_penalty += 30.0
        elif spf_result == "softfail":
            anomalies.append(
                "SPF verification SOFTFAIL: Sending IP is discouraged by domain owner policy (~all)."
            )
            score_penalty += 15.0
        elif spf_result == "none":
            anomalies.append("No SPF verification result found in mail server headers.")
            score_penalty += 5.0

        # 5. DKIM validation check
        if dkim_result == "fail":
            anomalies.append(
                "DKIM signature verification FAILED: Cryptographic signature could not be verified or email was altered in transit."
            )
            score_penalty += 25.0
        elif dkim_result == "none":
            anomalies.append("No DKIM cryptographic signature was verified.")
            score_penalty += 5.0

        # 6. DMARC validation check
        if dmarc_result == "fail":
            anomalies.append(
                "DMARC policy check FAILED: Email failed domain alignment and authentication requirements."
            )
            score_penalty += 35.0

        # 7. Missing or malformed Message-ID
        if not message_id:
            anomalies.append("Missing Message-ID header (RFC 5322 compliance anomaly).")
            score_penalty += 10.0
        elif not re.search(r"<.+@.+>", message_id):
            anomalies.append(f"Unusual Message-ID format: '{message_id}'.")
            score_penalty += 5.0

        # 8. Received chain analysis
        hop_count = len(received_headers)
        if hop_count == 0:
            anomalies.append("No Received headers found in message trace.")
            score_penalty += 10.0
        elif hop_count > 10:
            anomalies.append(f"Excessive number of mail hops ({hop_count} relays detected).")
            score_penalty += 10.0

        risk_score = min(100.0, max(0.0, score_penalty))
        if risk_score >= 60.0:
            risk_level = "high"
        elif risk_score >= 30.0:
            risk_level = "suspicious"
        else:
            risk_level = "low"

        return {
            "headers": headers_list,
            "spf_result": spf_result,
            "dkim_result": dkim_result,
            "dmarc_result": dmarc_result,
            "from_address": from_email,
            "reply_to": reply_email,
            "return_path": return_email,
            "anomalies": anomalies,
            "risk_score": round(risk_score, 1),
            "risk_level": risk_level,
        }

    def _parse_headers(self, raw_headers: str) -> Tuple[List[Dict[str, str]], Dict[str, str]]:
        """Parse raw RFC822 header block handling multi-line foldings."""
        headers_list = []
        headers_map = {}

        lines = raw_headers.splitlines()
        current_name = None
        current_value = []

        for line in lines:
            if not line.strip():
                continue
            if line.startswith((" ", "\t")) and current_name:
                # Continuation line
                current_value.append(line.strip())
            else:
                if current_name:
                    val_str = " ".join(current_value)
                    headers_list.append({"name": current_name, "value": val_str})
                    if current_name.lower() not in headers_map:
                        headers_map[current_name.lower()] = val_str
                parts = line.split(":", 1)
                if len(parts) == 2:
                    current_name = parts[0].strip()
                    current_value = [parts[1].strip()]
                else:
                    current_name = None
                    current_value = []

        if current_name:
            val_str = " ".join(current_value)
            headers_list.append({"name": current_name, "value": val_str})
            if current_name.lower() not in headers_map:
                headers_map[current_name.lower()] = val_str

        return headers_list, headers_map

    def _extract_email_and_domain(self, header_val: str) -> Tuple[str, str]:
        """Extract email address and domain from headers like 'Name <user@domain.com>'."""
        if not header_val:
            return "", ""
        match = re.search(r"[\w\.-]+@[\w\.-]+", header_val)
        if match:
            email_addr = match.group(0).lower()
            domain = email_addr.split("@")[-1]
            return email_addr, domain
        return header_val.strip(), ""

    def _extract_auth_result(self, auth_header: str, regex_pattern: str) -> str:
        """Extract spf/dkim/dmarc token result from Authentication-Results string."""
        if not auth_header:
            return "none"
        match = re.search(regex_pattern, auth_header, re.IGNORECASE)
        if match:
            return match.group(1).lower()
        return "none"
