"""Typosquatting detection for SentinelAI.

Detects domains that impersonate well-known brands using various
character-level similarity techniques.
"""

import difflib
from typing import Dict, Any

# Well-known brands to check against
KNOWN_BRANDS = [
    'google', 'facebook', 'apple', 'microsoft', 'amazon', 'paypal',
    'netflix', 'instagram', 'twitter', 'linkedin', 'github', 'dropbox',
    'yahoo', 'chase', 'wellsfargo', 'bankofamerica', 'citibank',
]

# Homoglyph substitution map: commonly used deceptive replacements to real brand letters
HOMOGLYPHS = {
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '4': 'a',
    '5': 's',
    '8': 'b',
    '@': 'a',
    'rn': 'm',
    'vv': 'w',
    'cl': 'd',
}

# QWERTY adjacent keys for keyboard-proximity typos
ADJACENT_KEYS = {
    'a': 'sqwz', 'b': 'vghn', 'c': 'xdfv', 'd': 'sfcxer',
    'e': 'wrsdf', 'f': 'dgrtcv', 'g': 'fhtybv', 'h': 'gjyubn',
    'i': 'ujkol', 'j': 'hkunmi', 'k': 'jlomi', 'l': 'kop',
    'm': 'njk', 'n': 'bhjm', 'o': 'iklp', 'p': 'ol',
    'q': 'wa', 'r': 'edft', 's': 'awedxz', 't': 'rfgy',
    'u': 'yhji', 'v': 'cfgb', 'w': 'qase', 'x': 'zsdc',
    'y': 'tghu', 'z': 'asx',
}


def _extract_domain_name(domain: str) -> str:
    """Extract the registrable domain name (without TLD) for comparison."""
    # Remove www prefix
    if domain.startswith('www.'):
        domain = domain[4:]
    # Split and take the main part (before TLD)
    parts = domain.split('.')
    if len(parts) >= 2:
        return parts[-2].lower()
    return domain.lower()


def _check_homoglyphs(domain_name: str, brand: str) -> bool:
    """Check if domain uses homoglyph substitution to mimic the brand."""
    modified = domain_name
    for fake, real in HOMOGLYPHS.items():
        modified = modified.replace(fake, real)
    if modified == brand or (modified != domain_name and difflib.SequenceMatcher(None, modified, brand).ratio() >= 0.8):
        return True
    return False


def _check_adjacent_key(domain_name: str, brand: str) -> bool:
    """Check if domain differs by adjacent keyboard key substitution."""
    if len(domain_name) != len(brand):
        return False
    diffs = 0
    for a, b in zip(domain_name, brand):
        if a != b:
            diffs += 1
            if diffs > 2:
                return False
            if a not in ADJACENT_KEYS or b not in ADJACENT_KEYS.get(a, ''):
                return False
    return diffs > 0


def _check_brand_as_subdomain(domain: str, brand: str) -> bool:
    """Check if brand name appears as a subdomain of an unrelated domain.

    E.g., paypal.evil-site.com
    """
    parts = domain.lower().split('.')
    if len(parts) < 3:
        return False
    # Check non-TLD, non-registered-domain parts
    subdomains = parts[:-2]
    for sub in subdomains:
        if brand in sub:
            return True
    return False


def check_typosquatting(domain: str) -> Dict[str, Any]:
    """Check if a domain is typosquatting a known brand.

    Applies multiple detection techniques:
    - SequenceMatcher similarity (threshold 0.8)
    - Character omission / addition
    - Adjacent keyboard key substitution
    - Homoglyph detection (0/o, 1/l, rn/m)
    - Brand name appearing as subdomain of unrelated domain

    Args:
        domain: The domain name to check (e.g., 'g00gle.com').

    Returns:
        Dict with is_typosquatting, similarity_score, matched_brand,
        and technique.
    """
    domain_name = _extract_domain_name(domain)
    domain_lower = domain.lower()

    best_match = {
        'is_typosquatting': False,
        'similarity_score': 0.0,
        'matched_brand': '',
        'technique': '',
    }

    for brand in KNOWN_BRANDS:
        # Skip exact match — that's the real brand
        if domain_name == brand:
            continue

        # 1. Sequence similarity (covers substitution, omission, addition)
        ratio = difflib.SequenceMatcher(None, domain_name, brand).ratio()
        if ratio >= 0.8 and ratio > best_match['similarity_score']:
            # Determine specific technique
            if len(domain_name) < len(brand):
                technique = 'character_omission'
            elif len(domain_name) > len(brand):
                technique = 'character_addition'
            else:
                technique = 'character_substitution'

            best_match = {
                'is_typosquatting': True,
                'similarity_score': round(ratio, 4),
                'matched_brand': brand,
                'technique': technique,
            }

        # 2. Homoglyph detection
        if _check_homoglyphs(domain_name, brand):
            homo_ratio = max(ratio, 0.85)
            if homo_ratio > best_match['similarity_score']:
                best_match = {
                    'is_typosquatting': True,
                    'similarity_score': round(homo_ratio, 4),
                    'matched_brand': brand,
                    'technique': 'homoglyph_substitution',
                }

        # 3. Adjacent key substitution
        if _check_adjacent_key(domain_name, brand):
            adj_ratio = max(ratio, 0.82)
            if adj_ratio > best_match['similarity_score']:
                best_match = {
                    'is_typosquatting': True,
                    'similarity_score': round(adj_ratio, 4),
                    'matched_brand': brand,
                    'technique': 'adjacent_key_substitution',
                }

        # 4. Brand as subdomain
        if _check_brand_as_subdomain(domain_lower, brand):
            sub_ratio = 0.75
            if not best_match['is_typosquatting'] or sub_ratio > best_match['similarity_score']:
                best_match = {
                    'is_typosquatting': True,
                    'similarity_score': sub_ratio,
                    'matched_brand': brand,
                    'technique': 'brand_as_subdomain',
                }

    return best_match
