
from sqlalchemy.orm import Session

from backend.models import ThreatIndicator
from src.url_detection.url_normalizer import (
    normalize_url,
    extract_domain,
    generate_url_hash
)


def check_url_threat_intel(db: Session, url: str) -> dict:
    """
    Check a URL against locally stored threat indicators.

    Exact URL matches use the SHA-256 B-tree index.
    Domain matches are returned as additional evidence only.

    A confirmed malicious result requires an active, verified,
    exact URL match.
    """

    normalized = normalize_url(url)
    domain = extract_domain(normalized)
    url_hash = generate_url_hash(normalized)

    # --------------------------------------------------
    # 1. Exact URL lookup using SHA-256 index
    # --------------------------------------------------

    hash_candidates = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.url_hash == url_hash,
            ThreatIndicator.is_active.is_(True)
        )
        .all()
    )

    # Verify normalized URL as an additional safeguard.
    exact_matches = [
        indicator
        for indicator in hash_candidates
        if indicator.normalized_url == normalized
    ]

    confirmed_matches = [
        indicator
        for indicator in exact_matches
        if indicator.is_verified
    ]

    # --------------------------------------------------
    # 2. Domain-level lookup
    # --------------------------------------------------

    domain_matches = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.domain == domain,
            ThreatIndicator.is_active.is_(True)
        )
        .limit(10)
        .all()
    )

    # --------------------------------------------------
    # 3. Prepare source information
    # --------------------------------------------------

    def serialize_indicator(indicator):
        return {
            "source": indicator.source,
            "threat_type": indicator.threat_type,
            "verified": indicator.is_verified,
            "domain": indicator.domain,
            "last_seen": (
                indicator.last_seen.isoformat()
                if indicator.last_seen
                else None
            )
        }

    exact_sources = [
        serialize_indicator(item)
        for item in exact_matches
    ]

    domain_sources = [
        serialize_indicator(item)
        for item in domain_matches
    ]

    # --------------------------------------------------
    # 4. Determine lookup result
    # --------------------------------------------------

    if confirmed_matches:
        verdict = "malicious"
        status = "confirmed_exact_match"

    elif exact_matches:
        verdict = "needs_review"
        status = "unverified_exact_match"

    elif domain_matches:
        verdict = "needs_review"
        status = "domain_indicator_found"

    else:
        verdict = "not_listed"
        status = "no_match_found"

    return {
        "url": url,
        "normalized_url": normalized,
        "domain": domain,
        "url_hash": url_hash,

        "verdict": verdict,
        "status": status,

        "exact_match": bool(exact_matches),
        "confirmed_match": bool(confirmed_matches),

        "exact_match_count": len(exact_matches),
        "domain_match_count": len(domain_matches),

        "exact_sources": exact_sources,
        "domain_sources": domain_sources,

        "message": {
            "malicious": "Verified active threat intelligence match found.",
            "needs_review": "Threat intelligence indicators require further investigation.",
            "not_listed": "No matching threat intelligence indicator found."
        }[verdict]
    }
