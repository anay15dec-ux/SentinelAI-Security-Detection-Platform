"""URL extraction utilities for SentinelAI."""

import re
from typing import List, Optional

# Comprehensive URL regex pattern
URL_PATTERN = re.compile(
    r'https?://(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}'
    r'(?::\d{1,5})?'
    r'(?:/[^\s<>"\')\]]*)?',
    re.IGNORECASE
)


def extract_urls_from_text(text: str) -> List[str]:
    """Extract URLs from plain text using regex.

    Args:
        text: Plain text content to scan for URLs.

    Returns:
        List of extracted URL strings.
    """
    if not text:
        return []
    return URL_PATTERN.findall(text)


def extract_urls_from_html(html: str) -> List[str]:
    """Extract URLs from HTML content using BeautifulSoup.

    Looks at href, src, and action attributes across all tags.

    Args:
        html: HTML content to scan for URLs.

    Returns:
        List of extracted URL strings.
    """
    if not html:
        return []

    urls = []
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html, 'html.parser')
        for attr in ('href', 'src', 'action'):
            for tag in soup.find_all(attrs={attr: True}):
                value = tag[attr]
                if value and value.startswith(('http://', 'https://')):
                    urls.append(value)
    except ImportError:
        # Fallback: extract URLs from HTML as plain text
        urls = extract_urls_from_text(html)

    return urls


def extract_all_urls(text: str, html: Optional[str] = None) -> List[str]:
    """Extract and deduplicate URLs from both text and optional HTML.

    Args:
        text: Plain text content.
        html: Optional HTML content.

    Returns:
        Deduplicated list of extracted URLs, preserving order.
    """
    urls = extract_urls_from_text(text)
    if html:
        urls.extend(extract_urls_from_html(html))

    # Deduplicate while preserving order
    seen = set()
    unique = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique
