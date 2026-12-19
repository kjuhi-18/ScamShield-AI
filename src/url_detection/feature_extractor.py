
import re
import ipaddress

from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "secure", "update",
    "password", "signin", "banking", "confirm", "wallet"
]

SUSPICIOUS_EXTENSIONS = [
    ".exe", ".scr", ".bat", ".cmd", ".msi",
    ".js", ".vbs", ".ps1", ".jar"
]


def extract_url_features(url: str) -> dict:

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")

    url = url.strip()
    parsed = urlparse(url)

    if not parsed.netloc:
        parsed = urlparse("//" + url)

    hostname = (parsed.hostname or "").lower().rstrip(".")
    domain_parts = hostname.split(".") if hostname else []

    url_length = len(url)
    domain_length = len(hostname)
    path_length = len(parsed.path)
    query_length = len(parsed.query)

    try:
        ipaddress.ip_address(hostname)
        is_ip_address = 1
        subdomain_count = 0
    except ValueError:
        is_ip_address = 0
        subdomain_count = max(0, len(domain_parts) - 2)

    digit_count = sum(char.isdigit() for char in url)
    letter_count = sum(char.isalpha() for char in url)
    special_char_count = sum(not char.isalnum() for char in url)

    digit_ratio = digit_count / url_length
    letter_ratio = letter_count / url_length
    special_char_ratio = special_char_count / url_length

    is_https = int(parsed.scheme.lower() == "https")
    has_at_symbol = int("@" in url)
    has_double_slash_redirect = int("//" in parsed.path)
    has_hyphen_in_domain = int("-" in hostname)

    has_encoded_chars = int(
        bool(re.search(r"%[0-9a-fA-F]{2}", url))
    )

    has_punycode = int(
        any(part.startswith("xn--") for part in domain_parts)
    )

    query_parameter_count = (
        len(parsed.query.split("&")) if parsed.query else 0
    )

    fragment_present = int(bool(parsed.fragment))

    # Additional 10 features

    dot_count = url.count(".")
    hyphen_count = url.count("-")
    underscore_count = url.count("_")

    hostname_digit_count = sum(
        char.isdigit() for char in hostname
    )

    path_depth = len([
        segment for segment in parsed.path.split("/")
        if segment
    ])

    hostname_label_max_length = max(
        (len(part) for part in domain_parts),
        default=0
    )

    url_lower = url.lower()

    suspicious_keyword_count = sum(
        url_lower.count(keyword)
        for keyword in SUSPICIOUS_KEYWORDS
    )

    path_lower = parsed.path.lower()

    has_suspicious_extension = int(
        any(path_lower.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS)
    )

    try:
        port = parsed.port
        has_port = int(port is not None and port not in (80, 443))
    except ValueError:
        has_port = 0

    encoded_sequence_count = len(
        re.findall(r"%[0-9a-fA-F]{2}", url)
    )

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "path_length": path_length,
        "query_length": query_length,
        "subdomain_count": subdomain_count,
        "digit_count": digit_count,
        "letter_count": letter_count,
        "special_char_count": special_char_count,
        "digit_ratio": digit_ratio,
        "letter_ratio": letter_ratio,
        "special_char_ratio": special_char_ratio,
        "is_https": is_https,
        "is_ip_address": is_ip_address,
        "has_at_symbol": has_at_symbol,
        "has_double_slash_redirect": has_double_slash_redirect,
        "has_hyphen_in_domain": has_hyphen_in_domain,
        "has_encoded_chars": has_encoded_chars,
        "has_punycode": has_punycode,
        "query_parameter_count": query_parameter_count,
        "fragment_present": fragment_present,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "underscore_count": underscore_count,
        "hostname_digit_count": hostname_digit_count,
        "path_depth": path_depth,
        "hostname_label_max_length": hostname_label_max_length,
        "suspicious_keyword_count": suspicious_keyword_count,
        "has_suspicious_extension": has_suspicious_extension,
        "has_port": has_port,
        "encoded_sequence_count": encoded_sequence_count
    }
