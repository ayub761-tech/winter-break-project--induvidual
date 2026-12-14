import ipaddress
import re
from typing import Dict, List
from urllib.parse import urlparse

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
}

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "click",
    "gq",
    "tk",
    "ml",
    "ga",
    "cf",
    "work",
    "support",
    "loan",
    "men",
}

LURE_KEYWORDS = [
    "login",
    "log-in",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "suspend",
    "suspended",
    "confirm",
    "password",
    "banking",
    "wallet",
    "invoice",
    "free",
]


def _normalize_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if url and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = f"http://{url}"
    return url


def _is_ip_address(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def extract_url_features(raw_url: str) -> Dict:
    normalized = _normalize_url(raw_url)
    parsed = urlparse(normalized)

    scheme = (parsed.scheme or "").lower()
    netloc = (parsed.netloc or "").lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    full_url = normalized

    host_parts = [p for p in hostname.split(".") if p]
    tld = host_parts[-1] if len(host_parts) >= 2 and not _is_ip_address(hostname) else ""
    subdomain_count = max(0, len(host_parts) - 2) if len(host_parts) >= 2 and not _is_ip_address(hostname) else 0

    matched_keywords: List[str] = [
        kw for kw in LURE_KEYWORDS if kw in f"{path.lower()}?{query.lower()}"
    ]

    has_at_symbol = "@" in netloc or "@" in full_url
    extra_double_slashes = max(0, full_url.count("//") - 1)
    is_shortener = any(hostname == s or hostname.endswith(f".{s}") for s in SHORTENER_DOMAINS)
    is_ip_host = _is_ip_address(hostname)
    is_punycode = "xn--" in hostname
    has_suspicious_tld = tld in SUSPICIOUS_TLDS

    return {
        "url": raw_url.strip(),
        "normalized_url": normalized,
        "scheme": scheme,
        "hostname": hostname,
        "tld": tld,
        "port": parsed.port,
        "url_length": len(full_url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": full_url.count("."),
        "hyphen_count": hostname.count("-"),
        "digit_count": sum(ch.isdigit() for ch in full_url),
        "subdomain_count": subdomain_count,
        "has_at_symbol": has_at_symbol,
        "extra_double_slashes": extra_double_slashes,
        "is_ip_host": is_ip_host,
        "is_punycode": is_punycode,
        "is_shortener": is_shortener,
        "has_suspicious_tld": has_suspicious_tld,
        "matched_keywords": matched_keywords,
    }
