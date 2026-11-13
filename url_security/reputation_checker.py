"""URL reputation checking via Google Safe Browsing API for SentinelAI."""

import os
import time
from typing import Dict, Any

SAFE_BROWSING_URL = 'https://safebrowsing.googleapis.com/v4/threatMatches:find'

# Rate limiting: max 10 requests per minute
_request_timestamps: list = []
MAX_REQUESTS_PER_MINUTE = 10
TIMEOUT_SECONDS = 10


def _rate_limit_check() -> bool:
    """Return True if we are within rate limits, cleaning old entries."""
    now = time.time()
    # Remove entries older than 60 seconds
    while _request_timestamps and _request_timestamps[0] < now - 60:
        _request_timestamps.pop(0)
    return len(_request_timestamps) < MAX_REQUESTS_PER_MINUTE


def _record_request():
    """Record a request timestamp for rate limiting."""
    _request_timestamps.append(time.time())


class ReputationChecker:
    """Check URL reputation using Google Safe Browsing API."""

    def __init__(self, api_key: str = None):
        """Initialize with an optional API key.

        Args:
            api_key: Google Safe Browsing API key. Falls back to
                     GOOGLE_SAFE_BROWSING_API_KEY env var.
        """
        self.api_key = api_key or os.environ.get('GOOGLE_SAFE_BROWSING_API_KEY', '')

    def check_url(self, url: str) -> Dict[str, Any]:
        """Check a URL against Google Safe Browsing API.

        Args:
            url: URL to check.

        Returns:
            Dict with status, details, and source fields.
        """
        if not self.api_key:
            return {
                'status': 'unknown',
                'details': 'No Google Safe Browsing API key configured',
                'source': 'none',
            }

        if not _rate_limit_check():
            return {
                'status': 'error',
                'details': 'Rate limit exceeded (max 10 requests/minute)',
                'source': 'rate_limiter',
            }

        try:
            import requests
        except ImportError:
            return {
                'status': 'error',
                'details': 'requests library not installed',
                'source': 'none',
            }

        payload = {
            'client': {
                'clientId': 'sentinelai',
                'clientVersion': '1.0.0',
            },
            'threatInfo': {
                'threatTypes': [
                    'MALWARE',
                    'SOCIAL_ENGINEERING',
                    'UNWANTED_SOFTWARE',
                    'POTENTIALLY_HARMFUL_APPLICATION',
                ],
                'platformTypes': ['ANY_PLATFORM'],
                'threatEntryTypes': ['URL'],
                'threatEntries': [{'url': url}],
            },
        }

        try:
            _record_request()
            response = requests.post(
                SAFE_BROWSING_URL,
                params={'key': self.api_key},
                json=payload,
                timeout=TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            data = response.json()

            if data.get('matches'):
                threat_types = [m.get('threatType', 'UNKNOWN') for m in data['matches']]
                return {
                    'status': 'malicious',
                    'details': f'Threats found: {", ".join(threat_types)}',
                    'source': 'google_safe_browsing',
                }
            else:
                return {
                    'status': 'safe',
                    'details': 'No threats found in Google Safe Browsing database',
                    'source': 'google_safe_browsing',
                }

        except requests.exceptions.Timeout:
            return {
                'status': 'error',
                'details': 'Request timed out',
                'source': 'google_safe_browsing',
            }
        except requests.exceptions.ConnectionError:
            return {
                'status': 'error',
                'details': 'Connection error while reaching Safe Browsing API',
                'source': 'google_safe_browsing',
            }
        except requests.exceptions.HTTPError as e:
            return {
                'status': 'error',
                'details': f'HTTP error: {e}',
                'source': 'google_safe_browsing',
            }
        except Exception as e:
            return {
                'status': 'error',
                'details': f'Unexpected error: {e}',
                'source': 'google_safe_browsing',
            }
