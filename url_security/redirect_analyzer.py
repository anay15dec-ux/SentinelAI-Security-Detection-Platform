"""Redirect chain analysis for SentinelAI.

Follows HTTP redirects and flags suspicious redirect patterns.
"""

from typing import Dict, Any, List
from urllib.parse import urlparse


def analyze_redirects(url: str) -> Dict[str, Any]:
    """Follow and analyze the redirect chain of a URL.

    Args:
        url: The starting URL to analyze.

    Returns:
        Dict with original_url, final_url, num_redirects, redirect_chain,
        is_suspicious, and reasons.
    """
    redirect_chain: List[Dict[str, Any]] = []
    current_url = url
    reasons: List[str] = []
    max_redirects = 10
    timeout = 10

    try:
        import requests
    except ImportError:
        return {
            'original_url': url,
            'final_url': url,
            'num_redirects': 0,
            'redirect_chain': [],
            'is_suspicious': False,
            'reasons': ['requests library not installed; redirect analysis skipped'],
        }

    try:
        for i in range(max_redirects):
            try:
                response = requests.head(
                    current_url,
                    allow_redirects=False,
                    timeout=timeout,
                    headers={'User-Agent': 'SentinelAI/1.0'},
                )
            except requests.exceptions.ConnectionError:
                # Try GET if HEAD fails
                try:
                    response = requests.get(
                        current_url,
                        allow_redirects=False,
                        timeout=timeout,
                        headers={'User-Agent': 'SentinelAI/1.0'},
                        stream=True,
                    )
                except requests.exceptions.ConnectionError as e:
                    reasons.append(f'Connection error at hop {i}: {e}')
                    break

            redirect_chain.append({
                'url': current_url,
                'status_code': response.status_code,
            })

            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get('Location', '')
                if not location:
                    break
                # Handle relative redirects
                if location.startswith('/'):
                    parsed = urlparse(current_url)
                    location = f'{parsed.scheme}://{parsed.netloc}{location}'
                current_url = location
            else:
                break
        else:
            reasons.append(f'Maximum redirect limit reached ({max_redirects})')

    except requests.exceptions.Timeout:
        reasons.append('Request timed out during redirect analysis')
    except requests.exceptions.TooManyRedirects:
        reasons.append('Too many redirects (requests library limit)')
    except Exception as e:
        reasons.append(f'Error during redirect analysis: {e}')

    # Determine final URL
    final_url = current_url
    num_redirects = max(0, len(redirect_chain) - 1)

    # Suspicious pattern checks
    is_suspicious = False

    # Too many redirects (more than 3)
    if num_redirects > 3:
        is_suspicious = True
        reasons.append(f'Excessive redirects: {num_redirects} hops')

    # Cross-domain redirect
    if redirect_chain:
        original_domain = urlparse(url).hostname or ''
        final_domain = urlparse(final_url).hostname or ''
        if original_domain and final_domain and original_domain != final_domain:
            is_suspicious = True
            reasons.append(
                f'Cross-domain redirect: {original_domain} → {final_domain}'
            )

        # Redirect to different TLD
        original_tld = original_domain.rsplit('.', 1)[-1] if '.' in original_domain else ''
        final_tld = final_domain.rsplit('.', 1)[-1] if '.' in final_domain else ''
        if original_tld and final_tld and original_tld != final_tld:
            is_suspicious = True
            reasons.append(
                f'Redirect to different TLD: .{original_tld} → .{final_tld}'
            )

        # Redirect to IP address
        import re
        ip_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
        if final_domain and ip_pattern.match(final_domain):
            is_suspicious = True
            reasons.append(f'Redirect to IP address: {final_domain}')

    return {
        'original_url': url,
        'final_url': final_url,
        'num_redirects': num_redirects,
        'redirect_chain': redirect_chain,
        'is_suspicious': is_suspicious,
        'reasons': reasons,
    }
