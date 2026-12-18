
import re
import ipaddress
from urllib.parse import urlparse

import tldextract


def extract_url_features(url: str) -> dict:
    """
    Extract 18 reproducible URL-only features.

    These definitions are designed for consistent
    training-time and inference-time processing.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL must be provided.")

    url = url.strip()

    # Parse URL
    parsed = urlparse(url if "://" in url else f"https://{url}")
    hostname = parsed.hostname or ""

    if not hostname:
        raise ValueError("Unable to extract hostname from URL.")

    # Domain and suffix information
    extracted = tldextract.extract(hostname)

    try:
        ipaddress.ip_address(hostname)
        is_ip = 1
    except ValueError:
        is_ip = 0

    domain_length = len(hostname)
    tld_length = len(extracted.suffix)

    subdomains = (
        extracted.subdomain.split(".")
        if extracted.subdomain else []
    )

    # Character features from the complete URL
    url_length = len(url)

    letters = sum(c.isalpha() for c in url)
    digits = sum(c.isdigit() for c in url)

    equals_count = url.count("=")
    question_count = url.count("?")
    ampersand_count = url.count("&")

    # Percent-encoding
    encoded_sequences = re.findall(r"%[0-9a-fA-F]{2}", url)
    obfuscated_count = len(encoded_sequences)

    # Other special characters exclude =, ?, &
    special_count = sum(
        not c.isalnum() and c not in "=?&"
        for c in url
    )

    return {
        "URLLength": url_length,
        "DomainLength": domain_length,
        "IsDomainIP": is_ip,
        "TLDLength": tld_length,
        "NoOfSubDomain": len(subdomains),
        "HasObfuscation": int(obfuscated_count > 0),
        "NoOfObfuscatedChar": obfuscated_count,
        "ObfuscationRatio": obfuscated_count / url_length,
        "NoOfLettersInURL": letters,
        "LetterRatioInURL": letters / url_length,
        "NoOfDegitsInURL": digits,
        "DegitRatioInURL": digits / url_length,
        "NoOfEqualsInURL": equals_count,
        "NoOfQMarkInURL": question_count,
        "NoOfAmpersandInURL": ampersand_count,
        "NoOfOtherSpecialCharsInURL": special_count,
        "SpacialCharRatioInURL": (
            (special_count + equals_count + question_count
             + ampersand_count) / url_length
        ),
        "IsHTTPS": int(parsed.scheme.lower() == "https")
    }
