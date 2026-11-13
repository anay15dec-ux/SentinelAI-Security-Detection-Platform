"""URL feature extraction and risk analysis for SentinelAI."""

import re
from typing import Dict, Any
from urllib.parse import urlparse

try:
    import tldextract
    _extract = tldextract.TLDExtract(suffix_list_urls=())
except Exception:
    _extract = None

# Known URL shortener domains
SHORTENER_DOMAINS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'j.mp', 'rb.gy', 'cutt.ly', 'shorturl.at', 'tiny.cc',
    'lnkd.in', 'db.tt', 'qr.ae', 'adf.ly', 'bit.do', 'mcaf.ee',
    'su.pr', 'cli.gs',
}

# Suspicious keywords in domain or path
SUSPICIOUS_KEYWORDS = {
    'login', 'verify', 'secure', 'account', 'update', 'confirm',
    'bank', 'paypal', 'signin', 'sign-in', 'password', 'credential',
    'suspend', 'alert', 'unlock', 'restore', 'billing', 'invoice',
    'payment', 'wallet', 'security', 'authenticate', 'validate',
    'ebay', 'amazon', 'apple', 'microsoft', 'netflix',
}

# IP address pattern in domain
IP_PATTERN = re.compile(
    r'^(\d{1,3}\.){3}\d{1,3}$'
)

# Feature weights for risk scoring
WEIGHTS = {
    'not_https': 5,
    'has_ip_address': 20,
    'is_shortened': 10,
    'is_punycode': 15,
    'has_suspicious_keywords': 8,  # per keyword, capped
    'excessive_length': 5,
    'excessive_subdomains': 10,
    'excessive_path_depth': 8,
    'has_at_symbol': 15,
    'has_double_slash_redirect': 12,
    'many_special_chars': 5,
    'suspicious_tld': 10,
}

SUSPICIOUS_TLDS = {
    'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'pw', 'cc',
    'club', 'work', 'buzz', 'surf', 'fit',
}


class URLAnalyzer:
    """Analyze URLs for phishing and malicious indicators."""

    def analyze_url(self, url: str) -> Dict[str, Any]:
        """Analyze a URL and return a comprehensive risk assessment.

        Args:
            url: The URL string to analyze.

        Returns:
            Dictionary with extracted features, risk score, risk level,
            and list of reasons.
        """
        parsed = urlparse(url)
        domain_full = parsed.hostname or parsed.netloc or ''
        path = parsed.path or ''

        # TLD extraction
        if _extract:
            extracted = _extract(url)
            domain_registered = getattr(extracted, "top_domain_under_public_suffix", None) or domain_full
            tld = extracted.suffix
            subdomain = extracted.subdomain
        else:
            # Fallback: simple split
            parts = domain_full.rsplit('.', 2)
            if len(parts) >= 2:
                tld = parts[-1]
                domain_registered = '.'.join(parts[-2:])
                subdomain = '.'.join(parts[:-2])
            else:
                tld = ''
                domain_registered = domain_full
                subdomain = ''

        num_subdomains = len(subdomain.split('.')) if subdomain else 0
        is_https = parsed.scheme == 'https'
        url_length = len(url)

        # IP address in domain
        has_ip_address = bool(IP_PATTERN.match(domain_full))

        # Shortened URL
        is_shortened = domain_full.lower() in SHORTENER_DOMAINS

        # Punycode (internationalized domain)
        is_punycode = 'xn--' in domain_full.lower()

        # Suspicious keywords in domain + path
        url_lower = url.lower()
        domain_lower = domain_full.lower()
        path_lower = path.lower()
        keywords_found = []
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in domain_lower or kw in path_lower:
                keywords_found.append(kw)
        has_suspicious_keywords = len(keywords_found) > 0

        # Special characters count
        special_chars = sum(1 for c in url if c in '@!-_.')
        num_special_chars = special_chars

        # Path depth
        path_segments = [s for s in path.split('/') if s]
        excessive_path_depth = len(path_segments) > 5

        # @ symbol in URL (before domain — credential trick)
        has_at_symbol = '@' in url

        # Double slash redirect (after ://)
        has_double_slash_redirect = '//' in url[url.find('://') + 3:] if '://' in url else '//' in url

        # --- Risk scoring ---
        risk_score = 0.0
        reasons = []

        if not is_https:
            risk_score += WEIGHTS['not_https']
            reasons.append('URL does not use HTTPS')

        if has_ip_address:
            risk_score += WEIGHTS['has_ip_address']
            reasons.append('Domain is an IP address')

        if is_shortened:
            risk_score += WEIGHTS['is_shortened']
            reasons.append(f'URL uses a known shortener service ({domain_full})')

        if is_punycode:
            risk_score += WEIGHTS['is_punycode']
            reasons.append('Domain uses punycode (possible homograph attack)')

        if has_suspicious_keywords:
            keyword_risk = min(len(keywords_found) * WEIGHTS['has_suspicious_keywords'], 25)
            risk_score += keyword_risk
            reasons.append(f'Suspicious keywords found: {", ".join(keywords_found)}')

        if url_length > 100:
            risk_score += WEIGHTS['excessive_length']
            reasons.append(f'Excessively long URL ({url_length} characters)')

        if num_subdomains > 3:
            risk_score += WEIGHTS['excessive_subdomains']
            reasons.append(f'Excessive subdomains ({num_subdomains})')

        if excessive_path_depth:
            risk_score += WEIGHTS['excessive_path_depth']
            reasons.append(f'Excessive path depth ({len(path_segments)} segments)')

        if has_at_symbol:
            risk_score += WEIGHTS['has_at_symbol']
            reasons.append('URL contains @ symbol (possible credential phishing trick)')

        if has_double_slash_redirect:
            risk_score += WEIGHTS['has_double_slash_redirect']
            reasons.append('URL contains double-slash redirect pattern')

        if num_special_chars > 10:
            risk_score += WEIGHTS['many_special_chars']
            reasons.append(f'High number of special characters ({num_special_chars})')

        if tld.lower() in SUSPICIOUS_TLDS:
            risk_score += WEIGHTS['suspicious_tld']
            reasons.append(f'Suspicious TLD: .{tld}')

        # Cap at 100
        risk_score = min(risk_score, 100.0)

        # Risk level
        if risk_score >= 70:
            risk_level = 'critical'
        elif risk_score >= 50:
            risk_level = 'high'
        elif risk_score >= 30:
            risk_level = 'medium'
        elif risk_score >= 10:
            risk_level = 'low'
        else:
            risk_level = 'minimal'

        return {
            'url': url,
            'domain': domain_registered,
            'tld': tld,
            'is_https': is_https,
            'url_length': url_length,
            'num_subdomains': num_subdomains,
            'has_ip_address': has_ip_address,
            'is_shortened': is_shortened,
            'is_punycode': is_punycode,
            'has_suspicious_keywords': has_suspicious_keywords,
            'suspicious_keywords_found': keywords_found,
            'risk_score': risk_score,
            'risk_level': risk_level,
            'reasons': reasons,
        }
