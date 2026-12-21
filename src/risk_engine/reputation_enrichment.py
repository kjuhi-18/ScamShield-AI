import json
import os
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import requests

from src.risk_engine.domain_intelligence import extract_registrable_domain
from src.url_detection.url_normalizer import normalize_url

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

DEFAULT_CONNECT_TIMEOUT = 3.0
DEFAULT_READ_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 512 * 1024  # 512 KB

CACHE_TTL_SECONDS = int(os.getenv("SCAMSHIELD_REPUTATION_CACHE_TTL", "600"))
MAX_CACHE_ENTRIES = 256
RATE_LIMIT_PER_MINUTE = int(os.getenv("SCAMSHIELD_REPUTATION_RPM", "20"))

# Privacy boundary: never send query strings or fragments to third parties by default.
ALLOW_PATH_TO_THIRD_PARTY = (
    os.getenv("SCAMSHIELD_REPUTATION_SEND_PATH", "false").lower() == "true"
)

VIRUSTOTAL_DOMAIN_API = "https://www.virustotal.com/api/v3/domains/"
SAFE_BROWSING_API = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)

USER_AGENT = "ScamShield-AI/1.0 (+bounded-reputation-enrichment)"

_cache_lock = threading.Lock()
_lookup_cache: dict[str, tuple[float, dict]] = {}
_request_timestamps: list[float] = []


# --------------------------------------------------
# PRIVACY & SANITIZATION
# --------------------------------------------------

def _sanitize_url_for_third_party(url: str) -> str:
    """
    Strip sensitive query parameters, fragments, and embedded credentials
    before transmitting an indicator to an approved third-party API.
    """
    normalized = normalize_url(url)
    parsed = urlsplit(normalized)

    hostname = (parsed.hostname or "").lower()
    scheme = parsed.scheme if parsed.scheme in ("http", "https") else "https"

    if parsed.port and (
        (scheme == "https" and parsed.port != 443)
        or (scheme == "http" and parsed.port != 80)
    ):
        netloc = f"{hostname}:{parsed.port}"
    else:
        netloc = hostname

    path = parsed.path if ALLOW_PATH_TO_THIRD_PARTY else "/"
    return f"{scheme}://{netloc}{path}"


def _check_rate_limit() -> bool:
    """Return True if an outbound lookup is within the per-minute limit."""
    now = time.monotonic()
    cutoff = now - 60.0

    with _cache_lock:
        while _request_timestamps and _request_timestamps[0] < cutoff:
            _request_timestamps.pop(0)
        if len(_request_timestamps) >= RATE_LIMIT_PER_MINUTE:
            return False
        _request_timestamps.append(now)
        return True


def _get_cached_result(cache_key: str) -> dict | None:
    now = time.monotonic()
    with _cache_lock:
        entry = _lookup_cache.get(cache_key)
        if entry is None:
            return None
        stored_at, payload = entry
        if (now - stored_at) >= CACHE_TTL_SECONDS:
            _lookup_cache.pop(cache_key, None)
            return None
        return dict(payload)


def _set_cached_result(cache_key: str, payload: dict) -> None:
    now = time.monotonic()
    with _cache_lock:
        if len(_lookup_cache) >= MAX_CACHE_ENTRIES:
            oldest_key = min(
                _lookup_cache,
                key=lambda k: _lookup_cache[k][0],
            )
            _lookup_cache.pop(oldest_key, None)
        _lookup_cache[cache_key] = (now, dict(payload))


def _read_bounded_json(response: requests.Response) -> dict | None:
    chunks = []
    total_bytes = 0
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        total_bytes += len(chunk)
        if total_bytes > MAX_RESPONSE_BYTES:
            return None
        chunks.append(chunk)

    data = json.loads(b"".join(chunks).decode("utf-8"))
    return data if isinstance(data, dict) else None


# --------------------------------------------------
# APPROVED PROVIDER ADAPTERS
# --------------------------------------------------

def _query_virustotal_domain(
    domain: str,
    api_key: str,
    retrieved_at: str,
) -> dict:
    """
    Query VirusTotal API v3 for a domain (never sends URL query parameters).
    """
    endpoint = f"{VIRUSTOTAL_DOMAIN_API}{quote(domain, safe='')}"
    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }

    try:
        with requests.get(
            endpoint,
            headers=headers,
            timeout=(DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT),
            allow_redirects=False,
            stream=True,
        ) as response:
            if response.status_code == 404:
                return {
                    "source": "virustotal_domain_api",
                    "retrieved_at": retrieved_at,
                    "status": "not_found",
                    "verification_status": "unverified",
                    "indicator_sent": domain,
                    "summary": "Domain was not present in VirusTotal.",
                }
            if response.status_code == 429:
                return {
                    "source": "virustotal_domain_api",
                    "retrieved_at": retrieved_at,
                    "status": "rate_limited",
                    "verification_status": "unavailable",
                    "indicator_sent": domain,
                    "summary": "VirusTotal API rate limit reached.",
                }
            if response.status_code != 200:
                return {
                    "source": "virustotal_domain_api",
                    "retrieved_at": retrieved_at,
                    "status": "unavailable",
                    "verification_status": "unavailable",
                    "indicator_sent": domain,
                    "summary": "VirusTotal API lookup did not succeed.",
                }

            data = _read_bounded_json(response)
            if data is None:
                return {
                    "source": "virustotal_domain_api",
                    "retrieved_at": retrieved_at,
                    "status": "malformed_response",
                    "verification_status": "unavailable",
                    "indicator_sent": domain,
                    "summary": "VirusTotal API returned an invalid response.",
                }

            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            if not isinstance(stats, dict):
                stats = {}

            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            harmless = int(stats.get("harmless", 0) or 0)
            undetected = int(stats.get("undetected", 0) or 0)

            verdict_signal = (
                "flagged" if (malicious > 0 or suspicious > 0) else "no_flags"
            )

            return {
                "source": "virustotal_domain_api",
                "retrieved_at": retrieved_at,
                "status": "success",
                "verification_status": "third_party_unverified",
                "indicator_sent": domain,
                "verdict_signal": verdict_signal,
                "engine_counts": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                },
                "summary": (
                    f"VirusTotal reported {malicious} malicious and "
                    f"{suspicious} suspicious vendor detections."
                ),
            }

    except requests.exceptions.Timeout:
        return {
            "source": "virustotal_domain_api",
            "retrieved_at": retrieved_at,
            "status": "timeout",
            "verification_status": "unavailable",
            "indicator_sent": domain,
            "summary": "VirusTotal API request timed out.",
        }
    except Exception:
        return {
            "source": "virustotal_domain_api",
            "retrieved_at": retrieved_at,
            "status": "unavailable",
            "verification_status": "unavailable",
            "indicator_sent": domain,
            "summary": "VirusTotal API lookup could not be completed.",
        }


def _query_google_safe_browsing(
    sanitized_url: str,
    api_key: str,
    retrieved_at: str,
) -> dict:
    """
    Query Google Safe Browsing Lookup API v4 using a privacy-sanitized URL
    (query parameters and fragments stripped by default).
    """
    payload = {
        "client": {
            "clientId": "scamshield-ai",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": sanitized_url}],
        },
    }

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }

    try:
        with requests.post(
            SAFE_BROWSING_API,
            params={"key": api_key},
            json=payload,
            headers=headers,
            timeout=(DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT),
            allow_redirects=False,
            stream=True,
        ) as response:
            if response.status_code == 429:
                return {
                    "source": "google_safe_browsing_v4",
                    "retrieved_at": retrieved_at,
                    "status": "rate_limited",
                    "verification_status": "unavailable",
                    "indicator_sent": sanitized_url,
                    "summary": "Google Safe Browsing rate limit reached.",
                }
            if response.status_code != 200:
                return {
                    "source": "google_safe_browsing_v4",
                    "retrieved_at": retrieved_at,
                    "status": "unavailable",
                    "verification_status": "unavailable",
                    "indicator_sent": sanitized_url,
                    "summary": "Google Safe Browsing lookup did not succeed.",
                }

            data = _read_bounded_json(response)
            if data is None:
                return {
                    "source": "google_safe_browsing_v4",
                    "retrieved_at": retrieved_at,
                    "status": "malformed_response",
                    "verification_status": "unavailable",
                    "indicator_sent": sanitized_url,
                    "summary": "Google Safe Browsing returned an invalid response.",
                }

            matches = data.get("matches", [])
            if not isinstance(matches, list):
                matches = []

            threat_types = sorted({
                str(match.get("threatType"))
                for match in matches
                if isinstance(match, dict) and match.get("threatType")
            })

            return {
                "source": "google_safe_browsing_v4",
                "retrieved_at": retrieved_at,
                "status": "success",
                "verification_status": "third_party_unverified",
                "indicator_sent": sanitized_url,
                "verdict_signal": "flagged" if threat_types else "no_flags",
                "threat_types": threat_types,
                "match_count": len(threat_types),
                "summary": (
                    f"Google Safe Browsing reported matches: {', '.join(threat_types)}."
                    if threat_types
                    else "Google Safe Browsing returned no matches for the sanitized URL."
                ),
            }

    except requests.exceptions.Timeout:
        return {
            "source": "google_safe_browsing_v4",
            "retrieved_at": retrieved_at,
            "status": "timeout",
            "verification_status": "unavailable",
            "indicator_sent": sanitized_url,
            "summary": "Google Safe Browsing request timed out.",
        }
    except Exception:
        return {
            "source": "google_safe_browsing_v4",
            "retrieved_at": retrieved_at,
            "status": "unavailable",
            "verification_status": "unavailable",
            "indicator_sent": sanitized_url,
            "summary": "Google Safe Browsing lookup could not be completed.",
        }


# --------------------------------------------------
# PUBLIC TOOL ENTRYPOINT
# --------------------------------------------------

def investigate_reputation(url: str) -> dict:
    """
    Query approved, opt-in third-party reputation APIs without visiting
    the target website or sending sensitive query parameters.

    Source outputs are kept strictly separate. If no external reputation
    API key is configured, returns an explicit 'deferred' status rather
    than using fragile scraping or fabricating scores.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    sanitized_url = _sanitize_url_for_third_party(url)
    parsed = urlsplit(sanitized_url)
    hostname = (parsed.hostname or "").lower()
    registrable_domain = extract_registrable_domain(hostname) or hostname

    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    retrieved_at = datetime.now(timezone.utc).isoformat()

    if not vt_key and not gsb_key:
        return {
            "tool": "reputation_enrichment",
            "status": "deferred",
            "sanitized_indicator": sanitized_url,
            "registrable_domain": registrable_domain,
            "sources": [],
            "configured_providers": [],
            "external_requests_made": 0,
            "retrieved_at": retrieved_at,
            "message": (
                "Live third-party reputation enrichment is deferred because no "
                "external API keys (VIRUSTOTAL_API_KEY or "
                "GOOGLE_SAFE_BROWSING_API_KEY) are configured. Local PostgreSQL "
                "threat-intelligence feeds (URLhaus/OpenPhish) remain active."
            ),
            "investigation_note": (
                "No website content was fetched and no third-party service was "
                "contacted."
            ),
        }

    cache_key = f"{sanitized_url}|{bool(vt_key)}|{bool(gsb_key)}"
    cached = _get_cached_result(cache_key)
    if cached is not None:
        cached["cache_hit"] = True
        cached["external_requests_made"] = 0
        return cached

    if not _check_rate_limit():
        return {
            "tool": "reputation_enrichment",
            "status": "rate_limited",
            "sanitized_indicator": sanitized_url,
            "registrable_domain": registrable_domain,
            "sources": [],
            "external_requests_made": 0,
            "retrieved_at": retrieved_at,
            "message": (
                "Local rate limit for external reputation enrichment was reached."
            ),
        }

    source_results = []
    configured = []

    if vt_key:
        configured.append("virustotal_domain_api")
        source_results.append(
            _query_virustotal_domain(registrable_domain, vt_key, retrieved_at)
        )

    if gsb_key:
        configured.append("google_safe_browsing_v4")
        source_results.append(
            _query_google_safe_browsing(sanitized_url, gsb_key, retrieved_at)
        )

    any_success = any(item["status"] == "success" for item in source_results)
    any_flagged = any(
        item.get("verdict_signal") == "flagged" for item in source_results
    )

    result = {
        "tool": "reputation_enrichment",
        "status": "success" if any_success else "unavailable",
        "sanitized_indicator": sanitized_url,
        "registrable_domain": registrable_domain,
        "configured_providers": configured,
        "sources": source_results,
        "any_source_flagged": any_flagged,
        "external_requests_made": len(configured),
        "cache_hit": False,
        "retrieved_at": retrieved_at,
        "message": (
            "External reputation lookup completed; source results are reported separately."
            if any_success
            else "Configured external reputation providers were unavailable."
        ),
        "investigation_note": (
            "Query parameters and fragments were stripped before calling "
            "external APIs. No website content was fetched."
        ),
    }

    if any_success:
        _set_cached_result(cache_key, result)

    return result
