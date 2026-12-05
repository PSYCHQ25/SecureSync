"""
=============================================================================
SecureSync – Multi Detection System
Module: safe_link_inspector.py
Description: Safe Link Inspector & Zero-Trust Domain Forensic Engine.
             Analyzes extracted and submitted URLs with strict Server-Side
             Request Forgery (SSRF) defense, heuristic brand spoofing checks,
             disposable TLD detection, and URL obfuscation resolution.
             CRITICAL SECURITY: Never executes or automatically fetches links.
=============================================================================
"""

import re
import html
import ipaddress
from urllib.parse import urlparse
from typing import Dict, Any, List, Tuple, Optional


# Known URL shorteners commonly abused in smishing and phishing
KNOWN_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly', 'ow.ly',
    'buff.ly', 'rb.gy', 'shorte.st', 'goo.gl', 't.me', 'wa.me',
    'short.io', 'clck.ru', 'qr.io', 'tiny.one', 'bl.ink',
    'rebrand.ly', 'snip.ly', 'x.co', 'v.gd', 'shorturl.at'
}

# High-risk disposable and abusive top-level domains
SUSPICIOUS_TLDS = {
    '.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.buzz',
    '.work', '.click', '.loan', '.racing', '.fit', '.support',
    '.zip', '.mov', '.phish', '.gdn', '.pw', '.monster',
    '.cyou', '.bar', '.cfd', '.sbs', '.bond', '.icu', '.vip',
    '.rest', '.country', '.download', '.stream', '.party', '.trade',
    '.review', '.live', '.kim', '.fail', '.link'
}

# Targeted financial, commercial, and social brands frequently spoofed
TARGETED_BRANDS = [
    'chase', 'wellsfargo', 'citi', 'bofa', 'bankofamerica', 'paypal',
    'apple', 'amazon', 'netflix', 'usps', 'fedex', 'dhl', 'ups',
    'whatsapp', 'google', 'facebook', 'instagram', 'cashapp', 'venmo',
    'microsoft', 'binance', 'coinbase', 'metamask'
]

# Official domain namespaces for targeted brands (exempt from spoofing flags)
OFFICIAL_BRAND_DOMAINS = {
    'chase': {'chase.com', 'jpmorganchase.com', 'chasepaymentech.com'},
    'wellsfargo': {'wellsfargo.com'},
    'citi': {'citi.com', 'citigroup.com', 'citibank.com'},
    'bofa': {'bofa.com', 'bankofamerica.com'},
    'bankofamerica': {'bankofamerica.com', 'bofa.com'},
    'paypal': {'paypal.com', 'paypal.me'},
    'apple': {'apple.com', 'icloud.com'},
    'amazon': {'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.in', 'amazon.jobs', 'aws.amazon.com'},
    'netflix': {'netflix.com'},
    'usps': {'usps.com', 'usps.gov'},
    'fedex': {'fedex.com'},
    'dhl': {'dhl.com', 'dhl.de'},
    'ups': {'ups.com'},
    'whatsapp': {'whatsapp.com', 'wa.me'},
    'google': {'google.com', 'google.co.uk', 'google.org', 'google.co.in', 'googledrive.com', 'gmail.com'},
    'facebook': {'facebook.com', 'fb.com'},
    'instagram': {'instagram.com'},
    'cashapp': {'cash.app'},
    'venmo': {'venmo.com'},
    'microsoft': {'microsoft.com', 'live.com', 'office.com', 'azure.com'},
    'binance': {'binance.com'},
    'coinbase': {'coinbase.com'},
    'metamask': {'metamask.io'}
}

# Trusted academic, government, reference, and developer domains
REPUTABLE_DOMAINS = {
    'github.com', 'github.io', 'gitlab.com', 'linkedin.com', 'arxiv.org',
    'doi.org', 'ieee.org', 'acm.org', 'springer.com', 'nature.com',
    'researchgate.net', 'scholar.google.com', 'biorxiv.org', 'medrxiv.org',
    'wikipedia.org', 'w3.org', 'ietf.org', 'sciencedirect.com', 'nih.gov',
    'pypi.org', 'kaggle.com', 'stackoverflow.com', 'medium.com', 'python.org',
    'apache.org', 'huggingface.co', 'openreview.net', 'semanticscholar.org',
    'neurips.cc', 'icml.cc', 'aclweb.org', 'cv-foundation.org'
}

ACADEMIC_GOV_TLDS = ('.edu', '.ac.uk', '.gov', '.mil')

# Common social-engineering phishing keywords embedded into subdomains or path tokens
PHISHING_KEYWORDS = [
    'verify-account', 'account-update', 'login-confirm', 'account-suspended',
    'claim-reward', 'prize-winner', 'password-reset', 'bank-alert',
    'security-center', 'billing-issue', 'unlock-account', 'auth-check',
    'wallet-connect', 'airdrop-claim', 'kyc-verification'
]


# -----------------------------------------------------------------------------
# SSRF Protection & IP Validation (Zero-Trust Defensive Policy)
# -----------------------------------------------------------------------------
def _extract_host_without_port(host_or_netloc: str) -> str:
    """Extracts lowercase hostname/IP without port, preserving IPv6 literals."""
    s = (host_or_netloc or '').strip().lower()
    if not s:
        return ''
    if s.startswith('['):
        end_bracket = s.find(']')
        if end_bracket != -1:
            return s[1:end_bracket]
        return s.lstrip('[')
    # Unbracketed IPv6 has multiple colons (e.g. ::1 or fe80::1)
    if s.count(':') > 1:
        return s
    return s.split(':')[0]


def is_ssrf_risk_address(hostname_or_ip: str) -> Tuple[bool, str]:
    """
    Evaluates whether a target hostname or IP address represents a Server-Side
    Request Forgery (SSRF) risk. Blocks:
      - Loopback addresses (127.0.0.0/8, ::1)
      - RFC1918 Private subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
      - Cloud instance metadata endpoints (169.254.169.254, fe80::/10)
      - Localhost and internal reserved hostnames
    """
    clean = _extract_host_without_port(hostname_or_ip)

    # Hostname checks
    if clean in ('localhost', 'localhost.localdomain', '127.0.0.1', '::1', '0.0.0.0'):
        return True, "Local loopback destination blocked by SSRF defense policy."

    if clean.endswith('.local') or clean.endswith('.internal') or clean.endswith('.onion'):
        return True, "Private/internal reserved namespace blocked by SSRF policy."

    # IP address parsing
    try:
        ip = ipaddress.ip_address(clean)
        if ip.is_loopback:
            return True, f"Loopback IP address {ip} blocked."
        if ip.is_private:
            return True, f"Private RFC1918 IP address {ip} blocked."
        if ip.is_link_local:
            return True, f"Link-local / Cloud metadata IP address {ip} blocked."
        if ip.is_reserved or ip.is_multicast:
            return True, f"Reserved/Multicast IP address {ip} blocked."
    except ValueError:
        pass  # Hostname is not a raw IP address

    return False, "Public routable domain syntax."


# -----------------------------------------------------------------------------
# Defanging & Safe String Representation
# -----------------------------------------------------------------------------
def defang_url(url: str) -> str:
    """
    Converts a live hyperlink into safe defanged text to prevent accidental clicking.
    Example: 'http://evil.com/login' -> 'hxxp://evil[.]com/login'
    """
    if not url:
        return ""
    d = url.replace('http://', 'hxxp://').replace('https://', 'hxxps://')
    d = d.replace('.', '[.]')
    return d


def deobfuscate_text_urls(text: str) -> str:
    """
    Normalizes common social-engineering URL obfuscation formats like [dot], (dot),
    {dot}, or spaced periods prior to analysis. Also handles defanged hxxp/hxxps schemes.
    """
    if not text:
        return ""
    t = re.sub(r'\[dot\]|\(dot\)|\{dot\}', '.', text, flags=re.IGNORECASE)
    t = re.sub(r'\[\.\]', '.', t)
    t = re.sub(r'hxxps://', 'https://', t, flags=re.IGNORECASE)
    t = re.sub(r'hxxp://', 'http://', t, flags=re.IGNORECASE)
    return t


# -----------------------------------------------------------------------------
# Deep Safe Link Inspection Engine
# -----------------------------------------------------------------------------
def inspect_single_link(raw_url: str) -> Dict[str, Any]:
    """
    Performs comprehensive static heuristic inspection of a single target URL.
    Guarantees that no external network requests or automated fetches are made.
    """
    cleaned_url = raw_url.strip()
    # Normalize obfuscated patterns if present
    deobfuscated = deobfuscate_text_urls(cleaned_url)
    was_obfuscated = (deobfuscated != cleaned_url)

    target_for_parsing = deobfuscated if deobfuscated.startswith(('http://', 'https://')) else f'http://{deobfuscated}'
    
    try:
        parsed = urlparse(target_for_parsing)
        # Handle userinfo trickery (e.g. http://google.com@attacker.com)
        has_at_symbol = '@' in target_for_parsing.split('/')[2] if len(target_for_parsing.split('/')) > 2 else ('@' in target_for_parsing)
        raw_netloc = parsed.netloc or parsed.path
        if '@' in raw_netloc:
            # The actual destination host is AFTER the @
            host = _extract_host_without_port(raw_netloc.split('@')[-1])
            spoofed_userinfo = raw_netloc.split('@')[0]
        else:
            host = _extract_host_without_port(raw_netloc)
            spoofed_userinfo = None
        path = parsed.path or ''
        query = parsed.query or ''
        port = parsed.port
    except Exception:
        host = cleaned_url.lower()
        path = ''
        query = ''
        port = None
        has_at_symbol = False
        spoofed_userinfo = None

    defanged = defang_url(cleaned_url)

    # 1. SSRF and IP evaluation
    is_ssrf, ssrf_reason = is_ssrf_risk_address(host)
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', host))

    # 2. Reputable domain check
    is_reputable = False
    if any(host.endswith(tld) for tld in ACADEMIC_GOV_TLDS):
        is_reputable = True
    else:
        for rep in REPUTABLE_DOMAINS:
            if host == rep or host.endswith('.' + rep):
                is_reputable = True
                break

    # 3. URL Shortener check
    is_shortener = (not is_reputable) and any(short in host for short in KNOWN_SHORTENERS)

    # 4. Suspicious TLD check
    has_suspicious_tld = (not is_reputable) and any(host.endswith(tld) for tld in SUSPICIOUS_TLDS)

    # 5. Brand Spoofing Check
    brand_spoofed = False
    spoofed_brand_name = None
    is_official = False
    if not is_reputable:
        # Check official brand domains first
        for brand, official_set in OFFICIAL_BRAND_DOMAINS.items():
            for off in official_set:
                if host == off or host.endswith('.' + off):
                    is_official = True
                    break
            if is_official:
                break

        if not is_official:
            tokens = [t for t in re.split(r'[\.\-_]', host) if t]
            for b in TARGETED_BRANDS:
                if b in tokens:
                    brand_spoofed = True
                    spoofed_brand_name = b
                    break

    # 6. Advanced Structural Heuristics
    # 6a. Punycode / IDN Homograph Spoofing
    is_punycode = (not is_reputable) and ('xn--' in host)

    # 6b. Non-standard Phishing Port
    has_non_standard_port = False
    if port is not None and port not in (80, 443, 8000, 3000, 5000):
        if port in (8080, 8443, 8888, 2082, 2083, 4444, 1337, 8081, 9999):
            has_non_standard_port = True

    # 6c. Fake Login Page / Credential Harvesting Lure
    auth_lure_keywords = {'login', 'signin', 'auth', 'portal', 'verify', 'account', 'banking', 'secure', 'webscr'}
    host_tokens = set(re.split(r'[\.\-_]', host.lower()))
    path_tokens = set(re.split(r'[\/\.\-_]', path.lower()))
    has_auth_tokens = bool(auth_lure_keywords.intersection(host_tokens.union(path_tokens)))
    is_fake_login = (not is_reputable) and has_auth_tokens and (brand_spoofed or has_suspicious_tld or len(host_tokens) >= 3)

    # 6d. Credential Harvesting Query Parameters
    has_credential_params = False
    if query:
        cred_params = re.findall(r'(?:token|session|auth|password|passwd|wallet|seed|redirect_uri)=', query, re.IGNORECASE)
        if cred_params and not is_reputable:
            has_credential_params = True

    # 6e. Domain Complexity / Lexical Entropy
    excessive_hyphens = (not is_reputable) and (host.count('-') >= 3)
    excessive_subdomains = (not is_reputable) and (len(host.split('.')) >= 4 and not is_ip)

    # 7. Phishing Pattern in domain or path
    phishing_patterns_matched = []
    combined_domain_path = f"{host} {path}".lower()
    for kw in PHISHING_KEYWORDS:
        if kw in combined_domain_path:
            phishing_patterns_matched.append(kw)

    # 8. Threat Classification and Indicator Rationale
    indicators: List[Dict[str, str]] = []
    if brand_spoofed and spoofed_brand_name:
        indicators.append({
            "name": f"Brand Spoofing ({spoofed_brand_name.title()})",
            "severity": "HIGH",
            "explanation": f"Domain host contains brand keyword '{spoofed_brand_name}' but does not match the official namespace. High probability of credential harvesting lure."
        })
    if is_fake_login:
        indicators.append({
            "name": "Deceptive Authentication / Fake Login Portal",
            "severity": "HIGH",
            "explanation": "Target combines login/authentication keywords with non-official or suspicious domain infrastructure, characteristic of credential phishing portals."
        })
    if has_at_symbol and spoofed_userinfo:
        indicators.append({
            "name": "Deceptive Userinfo URL Scheme (@ Trickery)",
            "severity": "HIGH",
            "explanation": f"URL embeds '@' symbol to mislead users into believing '{spoofed_userinfo}' is the target host, while the browser actually routes to '{host}'."
        })
    if is_punycode:
        indicators.append({
            "name": "Punycode / IDN Homograph Domain",
            "severity": "HIGH",
            "explanation": f"Host '{host}' uses Punycode (xn--) encoding, commonly used in homograph attacks to impersonate legitimate domains with visually identical Unicode characters."
        })
    if has_non_standard_port:
        indicators.append({
            "name": f"Non-Standard Phishing Port (:{port})",
            "severity": "MEDIUM",
            "explanation": f"Target routes through non-standard port :{port}, frequently utilized by ephemeral phishing kits and reverse proxies."
        })
    if has_credential_params:
        indicators.append({
            "name": "Suspicious Credential-Harvesting Query Parameters",
            "severity": "MEDIUM",
            "explanation": "URL query string contains authentication or token capture parameters on an unverified destination."
        })
    if excessive_hyphens or excessive_subdomains:
        indicators.append({
            "name": "Excessive Domain Lexical Complexity",
            "severity": "LOW",
            "explanation": f"Host exhibits high structural complexity ({host.count('-')} hyphens, {len(host.split('.'))} domain levels), typical of disposable phishing domain generation algorithms."
        })
    if is_shortener:
        indicators.append({
            "name": "Shortened URL Redirection",
            "severity": "MEDIUM",
            "explanation": f"Domain utilizes known shortener service '{host}'. Attackers use URL shorteners to mask final phishing payloads and bypass domain reputation filters."
        })
    if has_suspicious_tld:
        indicators.append({
            "name": "High-Abuse Disposable TLD",
            "severity": "MEDIUM",
            "explanation": f"Top-level domain '.{host.split('.')[-1]}' exhibits statistically elevated abuse rates in transient disposable phishing campaigns."
        })
    if is_ip:
        indicators.append({
            "name": "Raw Numeric IP Host",
            "severity": "HIGH",
            "explanation": "Destination uses a bare IP address rather than a registered domain name, commonly seen in command-and-control drops and unindexed phishing kits."
        })
    if was_obfuscated:
        indicators.append({
            "name": "Obfuscated Link Syntax ([dot] notation)",
            "severity": "MEDIUM",
            "explanation": "URL was formatted with [dot] or (dot) notation to evade automated email/chat security scanners."
        })
    if phishing_patterns_matched:
        indicators.append({
            "name": "Phishing Lure Keyword Pattern",
            "severity": "HIGH",
            "explanation": f"Domain or URI path includes known deception tokens: {', '.join(phishing_patterns_matched[:3])}."
        })
    if is_ssrf:
        indicators.append({
            "name": "SSRF / Internal Infrastructure Target",
            "severity": "CRITICAL",
            "explanation": ssrf_reason
        })

    # Overall Category
    high_count = sum(1 for i in indicators if i['severity'] in ('HIGH', 'CRITICAL'))
    if is_ssrf or (brand_spoofed and (has_suspicious_tld or is_shortener or is_fake_login or phishing_patterns_matched)) or is_punycode:
        category = "CONFIRMED_THREAT_LURE"
        risk_level = "CRITICAL" if (is_ssrf or (brand_spoofed and is_fake_login)) else "HIGH"
        status_label = "🚨 High-Risk Deceptive Lure"
    elif indicators and (high_count >= 1 or len(indicators) >= 2):
        category = "SUSPICIOUS_INDICATOR"
        risk_level = "HIGH" if high_count >= 1 else "MEDIUM"
        status_label = "⚠ Suspicious Unverified Destination"
    elif indicators:
        category = "SUSPICIOUS_INDICATOR"
        risk_level = "MEDIUM"
        status_label = "⚠ Suspicious Unverified Destination"
    elif is_reputable or is_official:
        category = "OFFICIAL_REPUTABLE"
        risk_level = "LOW"
        status_label = "✔ Reputable / Official Brand Domain"
    else:
        category = "STANDARD_UNVERIFIED"
        risk_level = "LOW"
        status_label = "ℹ Unverified Destination (Static Check Clean)"

    return {
        "original_raw": cleaned_url,
        "defanged": defanged,
        "domain": host,
        "path": path,
        "category": category,
        "risk_level": risk_level,
        "status_label": status_label,
        "is_reputable": is_reputable,
        "is_shortener": is_shortener,
        "has_suspicious_tld": has_suspicious_tld,
        "is_ip_address": is_ip,
        "is_ssrf_risk": is_ssrf,
        "brand_spoofing": brand_spoofed,
        "spoofed_brand": spoofed_brand_name,
        "is_fake_login": is_fake_login,
        "is_punycode": is_punycode,
        "has_at_symbol": has_at_symbol,
        "was_obfuscated": was_obfuscated,
        "phishing_patterns": phishing_patterns_matched,
        "indicators": indicators,
        "indicator_count": len(indicators),
        "unverified_warning": (
            "Unverified Destination: Static structural inspection only. External network resolution and live crawling are prohibited by Zero-Trust SSRF defense policy."
            if not is_reputable else None
        )
    }


def extract_and_inspect_all_urls(text: str) -> Tuple[List[Dict[str, Any]], str]:
    """
    Extracts all URLs from text (including obfuscated URLs), evaluates each via
    Safe Link Inspector, and produces a sanitized, defanged display text.
    """
    if not text:
        return [], ""

    deobfuscated_text = deobfuscate_text_urls(text)
    url_pattern = r'(?:https?://|www\.)[^\s<>"\'{}|\\^`\[\]]+|[a-zA-Z0-9.-]+\.(?:com|org|net|xyz|top|info|biz|co|us|uk|de|io|me|tv|xyz|edu|gov|pw|zip|monster)(?:/[^\s<>"\'{}|\\^`\[\]]*)?'
    found_urls = re.findall(url_pattern, deobfuscated_text, re.IGNORECASE)

    seen = set()
    unique_urls = []
    for u in found_urls:
        if u not in seen:
            seen.add(u)
            unique_urls.append(u)

    inspections = []
    safe_display = html.escape(text.replace('\x00', ''))

    for u in unique_urls:
        info = inspect_single_link(u)
        inspections.append(info)
        # Safely quarantine link in display text
        escaped_u = html.escape(u)
        safe_display = safe_display.replace(escaped_u, f"[SAFE LINK INSPECTOR: {info['defanged']}]")

    return inspections, safe_display

