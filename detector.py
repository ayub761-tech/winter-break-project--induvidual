from typing import Dict, List
from features import extract_url_features


def score_url(raw_url: str) -> Dict:
    feat = extract_url_features(raw_url)
    score = 0
    reasons: List[str] = []

    if feat["is_ip_host"]:
        score += 35
        reasons.append(f"Raw IP address used as host ({feat['hostname']})")

    if feat["is_punycode"]:
        score += 30
        reasons.append(f"Punycode / internationalized domain detected ({feat['hostname']})")

    if feat["has_at_symbol"]:
        score += 25
        reasons.append("'@' symbol present in URL (potential userinfo/host confusion)")

    if feat["extra_double_slashes"] > 0:
        score += 20
        reasons.append(f"Extra '//' sequences detected ({feat['extra_double_slashes']})")

    if feat["is_shortener"]:
        score += 20
        reasons.append(f"URL shortener domain detected ({feat['hostname']})")

    if feat["has_suspicious_tld"]:
        score += 15
        reasons.append(f"Uncommon or high-abuse TLD (.{feat['tld']})")

    if feat["subdomain_count"] >= 3:
        score += 15
        reasons.append(f"High subdomain depth ({feat['subdomain_count']} subdomains)")

    if feat["url_length"] >= 75:
        score += 15
        reasons.append(f"Long URL length ({feat['url_length']} characters)")
    elif feat["url_length"] >= 54:
        score += 8
        reasons.append(f"Moderately long URL ({feat['url_length']} characters)")

    if feat["hostname_length"] >= 30:
        score += 10
        reasons.append(f"Long hostname ({feat['hostname_length']} characters)")

    if feat["hyphen_count"] >= 2:
        score += 10
        reasons.append(f"Multiple hyphens in hostname ({feat['hyphen_count']})")

    if feat["digit_count"] >= 4:
        score += 10
        reasons.append(f"High digit count in URL ({feat['digit_count']} digits)")

    if feat["port"] is not None and feat["port"] not in (80, 443):
        score += 15
        reasons.append(f"Non-standard port specified ({feat['port']})")

    keywords = feat["matched_keywords"]
    if len(keywords) >= 2:
        score += 20
        reasons.append(f"Multiple lure keywords in path/query: {', '.join(keywords)}")
    elif len(keywords) == 1:
        score += 10
        reasons.append(f"Lure keyword in path/query: {keywords[0]}")

    final_score = max(0, min(100, score))

    if final_score >= 65:
        verdict = "Phishing"
        risk_level = "High"
    elif final_score >= 30:
        verdict = "Suspicious"
        risk_level = "Medium"
    else:
        verdict = "Benign"
        risk_level = "Low"

    return {
        "url": feat["url"],
        "hostname": feat["hostname"],
        "risk_score": final_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "reasons": reasons,
        "features": feat,
    }
