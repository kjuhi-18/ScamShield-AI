
import ipaddress
import re
from urllib.parse import urlsplit, unquote


# Known URL-shortening services.
# Their presence is a reason for caution, not proof of phishing.
URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "ow.ly",
}

SUSPICIOUS_KEYWORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "password",
    "credential",
    "account",
    "secure",
    "update",
    "banking",
    "wallet",
    "confirm",
    "payment",
    "authenticate",
}

SUSPICIOUS_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".msi",
    ".js",
    ".vbs",
    ".ps1",
}

COMMON_PORTS = {80, 443}


def normalize_url(url: str) -> str:
    """
    Normalize a URL for analysis.

    If no scheme is supplied, https:// is added for parsing.
    This does NOT mean the website actually supports HTTPS.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Please provide a valid URL.")

    url = url.strip()

    if any(ord(char) < 32 for char in url):
        raise ValueError("URL contains invalid control characters.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        if not parsed.hostname:
            raise ValueError("URL does not contain a valid hostname.")

        # Accessing .port also validates malformed port values.
        _ = parsed.port

        return url

    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc


def get_hostname(parsed) -> str:
    """Return a normalized hostname in ASCII/IDNA form."""
    hostname = parsed.hostname

    if not hostname:
        return ""

    hostname = hostname.rstrip(".").lower()

    try:
        return hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return hostname


def is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def add_indicator(indicators, name, description, points):
    indicators.append({
        "name": name,
        "description": description,
        "points": points,
    })


def analyze_url(url: str) -> dict:
    """
    Analyze a URL using explainable structural heuristics.

    risk_score is a heuristic score, NOT a phishing probability.
    This function does not visit or fetch the submitted website.
    """

    normalized_url = normalize_url(url)
    parsed = urlsplit(normalized_url)

    hostname = get_hostname(parsed)
    path = parsed.path or ""
    query = parsed.query or ""
    scheme = parsed.scheme.lower()

    indicators = []
    score = 0

    # --------------------------------------------------
    # 1. Hostname analysis
    # --------------------------------------------------

    ip_based = is_ip_address(hostname)

    if ip_based:
        add_indicator(
            indicators,
            "IP_ADDRESS_HOST",
            "The URL uses an IP address instead of a domain name.",
            25,
        )
        score += 25

    if "xn--" in hostname:
        add_indicator(
            indicators,
            "PUNYCODE_HOST",
            "The hostname contains an encoded internationalized label.",
            15,
        )
        score += 15

    labels = hostname.split(".") if hostname else []

    if len(labels) >= 5:
        add_indicator(
            indicators,
            "MANY_HOSTNAME_LABELS",
            "The hostname contains an unusually large number of labels.",
            8,
        )
        score += 8

    if "@" in normalized_url:
        add_indicator(
            indicators,
            "AT_SYMBOL",
            "The URL contains @, which can obscure the actual hostname.",
            20,
        )
        score += 20

    # --------------------------------------------------
    # 2. URL structure analysis
    # --------------------------------------------------

    if re.search(r"%[0-9a-fA-F]{2}", normalized_url):
        add_indicator(
            indicators,
            "ENCODED_CHARACTERS",
            "The URL contains percent-encoded characters.",
            5,
        )
        score += 5

    if scheme == "http":
        add_indicator(
            indicators,
            "NO_HTTPS",
            "The URL uses HTTP instead of HTTPS.",
            3,
        )
        score += 3

    try:
        port = parsed.port
    except ValueError:
        port = None

    if port is not None and port not in COMMON_PORTS:
        add_indicator(
            indicators,
            "UNCOMMON_PORT",
            f"The URL uses a non-standard port ({port}).",
            8,
        )
        score += 8

    if len(normalized_url) > 150:
        add_indicator(
            indicators,
            "VERY_LONG_URL",
            "The URL is unusually long.",
            5,
        )
        score += 5

    # --------------------------------------------------
    # 3. Domain reputation-style heuristics
    # --------------------------------------------------

    if hostname in URL_SHORTENERS:
        add_indicator(
            indicators,
            "URL_SHORTENER",
            "The URL uses a known URL-shortening service.",
            12,
        )
        score += 12

    # --------------------------------------------------
    # 4. Path and query analysis
    # --------------------------------------------------

    decoded_path = unquote(path).lower()
    decoded_query = unquote(query).lower()

    combined_text = f"{hostname} {decoded_path} {decoded_query}"

    found_keywords = sorted({
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if re.search(rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])",
                     combined_text)
    })

    if found_keywords:
        points = min(12, len(found_keywords) * 4)

        add_indicator(
            indicators,
            "SUSPICIOUS_KEYWORDS",
            "Potentially sensitive-action keywords detected: "
            + ", ".join(found_keywords),
            points,
        )
        score += points

    lower_path = decoded_path

    if any(lower_path.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
        add_indicator(
            indicators,
            "SUSPICIOUS_FILE_EXTENSION",
            "The URL points to a potentially executable or script file.",
            12,
        )
        score += 12

    # --------------------------------------------------
    # 5. Final risk assessment
    # --------------------------------------------------

    score = min(score, 100)

    if score < 20:
        risk_level = "LOW"
    elif score < 40:
        risk_level = "MODERATE"
    elif score < 65:
        risk_level = "HIGH"
    else:
        risk_level = "VERY HIGH"

    features = {
        "hostname": hostname,
        "scheme": scheme,
        "url_length": len(normalized_url),
        "domain_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "hostname_label_count": len(labels),
        "is_ip_address": ip_based,
        "has_punycode": "xn--" in hostname,
        "has_at_symbol": "@" in normalized_url,
        "has_encoded_characters": bool(
            re.search(r"%[0-9a-fA-F]{2}", normalized_url)
        ),
        "uses_https": scheme == "https",
        "uses_url_shortener": hostname in URL_SHORTENERS,
        "suspicious_keywords": found_keywords,
        "has_suspicious_extension": any(
            lower_path.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS
        ),
    }

    return {
        "original_url": url,
        "normalized_url": normalized_url,
        "risk_score": score,
        "risk_level": risk_level,
        "indicators": indicators,
        "features": features,
        "analysis_type": "heuristic_url_analysis",
        "score_is_probability": False,
    }
