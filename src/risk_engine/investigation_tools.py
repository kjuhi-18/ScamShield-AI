from urllib.parse import urlsplit
import ipaddress

from src.risk_engine.dns_investigator import investigate_dns
from src.risk_engine.domain_intelligence import investigate_domain_intelligence
from src.risk_engine.reputation_enrichment import investigate_reputation
from src.risk_engine.tls_investigator import investigate_tls
from src.url_detection.threat_intel import check_url_threat_intel
from src.url_detection.url_normalizer import (
    normalize_url,
    extract_domain
)


# --------------------------------------------------
# TOOL 1: URL STRUCTURE INSPECTOR
# --------------------------------------------------

def inspect_url_structure(url: str) -> dict:
    """
    Inspect URL structure without visiting the website.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    normalized = normalize_url(url)
    parsed = urlsplit(normalized)

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("URL hostname could not be determined.")

    has_ip_address = False
    is_public_ip = None

    try:
        ip = ipaddress.ip_address(hostname)
        has_ip_address = True
        is_public_ip = ip.is_global
    except ValueError:
        pass

    return {
        "tool": "url_structure_inspector",
        "status": "success",
        "original_url": url,
        "normalized_url": normalized,
        "scheme": parsed.scheme,
        "hostname": hostname,
        "domain": extract_domain(normalized),
        "path": parsed.path,
        "has_query": bool(parsed.query),
        "has_fragment": bool(parsed.fragment),
        "uses_https": parsed.scheme == "https",
        "contains_credentials": (
            parsed.username is not None or
            parsed.password is not None
        ),
        "is_ip_address": has_ip_address,
        "is_public_ip": is_public_ip,
        "investigation_note": (
            "URL structure inspected without making a network request."
        )
    }


# --------------------------------------------------
# TOOL 2: THREAT INTELLIGENCE LOOKUP
# --------------------------------------------------

def investigate_threat_intelligence(db, url: str) -> dict:
    """
    Search PostgreSQL threat intelligence.
    """

    result = check_url_threat_intel(db, url)

    return {
        "tool": "threat_intelligence_lookup",
        "status": "success",
        "verdict": result["verdict"],
        "match_status": result["status"],
        "exact_match": result["exact_match"],
        "confirmed_match": result["confirmed_match"],
        "exact_match_count": result["exact_match_count"],
        "domain_match_count": result["domain_match_count"],
        "exact_sources": result["exact_sources"],
        "domain_sources": result["domain_sources"],
        "message": result["message"]
    }


def investigate_dns_records(url: str) -> dict:
    return investigate_dns(url)


def investigate_tls_certificate(url: str) -> dict:
    return investigate_tls(url)


def investigate_domain(url: str) -> dict:
    return investigate_domain_intelligence(url)


def investigate_url_reputation(url: str) -> dict:
    return investigate_reputation(url)


# --------------------------------------------------
# CONTROLLED TOOL REGISTRY
# --------------------------------------------------

TOOL_REGISTRY = {
    "url_structure_inspector": {
        "description": (
            "Inspects URL structure, hostname, scheme, "
            "path and IP address characteristics. "
            "Does not visit the URL."
        ),
        "requires_database": False,
        "function": inspect_url_structure
    },
    "dns_investigator": {
        "description": (
            "Resolves DNS A and AAAA records and identifies "
            "whether returned IP addresses are public, private, "
            "loopback, or otherwise non-public. Does not connect "
            "to the target website."
        ),
        "requires_database": False,
        "function": investigate_dns_records
    },
    "tls_investigator": {
        "description": (
            "Inspects HTTPS certificates, validates certificate chains "
            "and hostname identity using a pinned public IP. "
            "Does not fetch webpage content."
        ),
        "requires_database": False,
        "function": investigate_tls_certificate
    },
    "domain_intelligence": {
        "description": (
            "Queries authoritative RDAP registration metadata for the "
            "registrable domain using IANA RDAP DNS bootstrap. "
            "Does not visit the target website."
        ),
        "requires_database": False,
        "function": investigate_domain
    },
    "reputation_enrichment": {
        "description": (
            "Queries approved opt-in third-party reputation APIs "
            "(VirusTotal/Google Safe Browsing) using privacy-sanitized "
            "indicators. Returns deferred status when API keys are unset."
        ),
        "requires_database": False,
        "function": investigate_url_reputation
    },
    "threat_intelligence_lookup": {
        "description": (
            "Checks the PostgreSQL threat intelligence "
            "database for exact URL and domain indicators."
        ),
        "requires_database": True,
        "function": investigate_threat_intelligence
    }
}


# --------------------------------------------------
# AVAILABLE TOOLS
# --------------------------------------------------

def get_available_tools() -> list:
    """
    Return descriptions of registered tools.
    """

    return [
        {
            "name": name,
            "description": details["description"],
            "requires_database": details["requires_database"]
        }
        for name, details in TOOL_REGISTRY.items()
    ]


# --------------------------------------------------
# TOOL EXECUTION
# --------------------------------------------------

def run_investigation_tool(
    tool_name: str,
    arguments: dict,
    db=None
) -> dict:
    """
    Execute only explicitly registered investigation tools.
    """

    if tool_name not in TOOL_REGISTRY:
        raise ValueError(
            f"Investigation tool '{tool_name}' is not permitted."
        )

    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a dictionary.")

    if set(arguments) != {"url"}:
        raise ValueError(
            "This tool accepts only the 'url' argument."
        )

    url = arguments["url"]

    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    tool = TOOL_REGISTRY[tool_name]

    if tool["requires_database"] and db is None:
        raise ValueError(
            "A database session is required for this tool."
        )

    if tool["requires_database"]:
        return tool["function"](db, url)

    return tool["function"](url)
