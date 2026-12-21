import ipaddress
import json
import os
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import requests
import tldextract

from src.url_detection.url_normalizer import normalize_url

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_CACHE_TTL_SECONDS = 86400  # 24 hours
DEFAULT_CONNECT_TIMEOUT = 2.0
DEFAULT_READ_TIMEOUT = 3.5
BOOTSTRAP_CONNECT_TIMEOUT = 2.0
BOOTSTRAP_READ_TIMEOUT = 3.5
STREAM_CHUNK_BYTES = 32768
MAX_BOOTSTRAP_BYTES = 2 * 1024 * 1024  # 2 MB (decompressed)
MAX_RDAP_RESPONSE_BYTES = 512 * 1024   # 512 KB (decompressed)

# Configurable threshold for newly registered domain supporting signal.
NEW_DOMAIN_THRESHOLD_DAYS = int(
    os.getenv("SCAMSHIELD_NEW_DOMAIN_DAYS", "30")
)

USER_AGENT = "ScamShield-AI/1.0 (+bounded-rdap-metadata-lookup)"

# Offline Public Suffix List extractor (uses bundled snapshot; no network fetch or lock file).
_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    fallback_to_snapshot=True,
    cache_dir=None,
)

# Reusable HTTPS session for connection pooling / keep-alive (redirects always disabled per request).
_http_session = requests.Session()
_http_session.trust_env = False

# In-memory IANA RDAP bootstrap cache with single-flight loading lock.
_bootstrap_lock = threading.Lock()
_bootstrap_load_lock = threading.Lock()
_bootstrap_cache = {
    "fetched_at": 0.0,
    "tld_to_urls": None,
}

# Status strings that indicate a domain may be expired.
_EXPIRED_STATUS_KEYWORDS = (
    "redemptionperiod",
    "redemption period",
    "pendingdelete",
    "pending delete",
    "expired",
    "autoRenewPeriod".lower(),
)


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def extract_registrable_domain(hostname: str) -> str | None:
    """
    Derive the registrable domain from a hostname using the bundled
    Public Suffix List snapshot (e.g. www.example.co.uk -> example.co.uk).

    Returns None for IP literals, localhost, or invalid hostnames.
    """
    if not isinstance(hostname, str) or not hostname.strip():
        return None

    clean_host = hostname.strip().lower().rstrip(".")

    if not clean_host or clean_host == "localhost":
        return None

    # Reject IP literals.
    try:
        ipaddress.ip_address(clean_host)
        return None
    except ValueError:
        pass

    extracted = _TLD_EXTRACTOR(clean_host)
    if not extracted.domain or not extracted.suffix:
        return None

    registrable = f"{extracted.domain}.{extracted.suffix}".lower()
    return registrable


def _parse_iso_datetime(value: str | None) -> datetime | None:
    """Parse an ISO-8601 date/datetime string into timezone-aware UTC."""
    if not isinstance(value, str) or not value.strip():
        return None

    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _bounded_https_get_json(
    url: str,
    max_bytes: int,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
    deadline: float | None = None,
) -> tuple[str, dict | None]:
    """
    Perform a safe, bounded HTTPS GET request expecting JSON.

    Security controls:
    - HTTPS scheme only
    - Redirects disabled (allow_redirects=False)
    - Strict connect/read timeouts clamped to optional total deadline
    - Streamed response with hard decompressed byte limit and per-chunk deadline check

    Returns (status_code_label, parsed_json_or_none).
    status_code_label is one of:
      'ok', 'not_found', 'rate_limited', 'timeout',
      'malformed_response', 'unavailable'
    """
    parsed_url = urlsplit(url)
    if parsed_url.scheme != "https" or not parsed_url.hostname:
        return "unavailable", None

    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0.25:
            return "timeout", None
        effective_connect = min(connect_timeout, max(0.25, remaining * 0.45))
        effective_read = min(read_timeout, max(0.25, remaining - 0.1))
    else:
        effective_connect = connect_timeout
        effective_read = read_timeout

    headers = {
        "Accept": "application/rdap+json, application/json",
        "Accept-Encoding": "gzip, deflate",
        "User-Agent": USER_AGENT,
    }

    try:
        with _http_session.get(
            url,
            headers=headers,
            timeout=(effective_connect, effective_read),
            allow_redirects=False,
            stream=True,
        ) as response:
            status = response.status_code

            if status == 404:
                return "not_found", None

            if status == 429:
                return "rate_limited", None

            # Redirects are intentionally not followed.
            if 300 <= status < 400:
                return "unavailable", None

            if status >= 500 or status != 200:
                return "unavailable", None

            chunks = []
            total_bytes = 0

            for chunk in response.iter_content(chunk_size=STREAM_CHUNK_BYTES):
                if deadline is not None and time.monotonic() >= deadline:
                    return "timeout", None
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    return "malformed_response", None
                chunks.append(chunk)

            raw_bytes = b"".join(chunks)

        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            return "malformed_response", None

        return "ok", data

    except requests.exceptions.Timeout:
        return "timeout", None

    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return "malformed_response", None

    except requests.exceptions.RequestException:
        return "unavailable", None

    except Exception:
        return "unavailable", None


def _parse_bootstrap_data(data: dict) -> dict[str, list[str]] | None:
    """
    Validate IANA RDAP DNS bootstrap JSON and return a mapping of
    lowercase TLD -> list of approved HTTPS base URLs.
    """
    services = data.get("services")
    if not isinstance(services, list):
        return None

    tld_to_urls: dict[str, list[str]] = {}

    for entry in services:
        if not isinstance(entry, list) or len(entry) != 2:
            continue

        tlds, urls = entry
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue

        safe_https_urls = []
        for candidate in urls:
            if not isinstance(candidate, str):
                continue
            cleaned = candidate.strip()
            parsed = urlsplit(cleaned)
            if parsed.scheme == "https" and parsed.hostname:
                safe_https_urls.append(cleaned.rstrip("/") + "/")

        if not safe_https_urls:
            continue

        for tld in tlds:
            if isinstance(tld, str) and tld.strip():
                key = tld.strip().lower().lstrip(".")
                if key:
                    tld_to_urls[key] = safe_https_urls

    return tld_to_urls if tld_to_urls else None


def _load_rdap_bootstrap(
    force_refresh: bool = False,
    deadline: float | None = None,
) -> tuple[str, dict[str, list[str]] | None, int]:
    """
    Load and cache IANA RDAP DNS bootstrap data using single-flight locking
    and stale-while-revalidate fallback.

    Returns (status, tld_map_or_none, external_requests_made).
    """
    now = time.monotonic()

    with _bootstrap_lock:
        cached_map = _bootstrap_cache["tld_to_urls"]
        fetched_at = _bootstrap_cache["fetched_at"]
        if (
            not force_refresh
            and cached_map is not None
            and (now - fetched_at) < BOOTSTRAP_CACHE_TTL_SECONDS
        ):
            return "ok", cached_map, 0

    # Serialize concurrent cold fetches so only one thread contacts IANA.
    if not _bootstrap_load_lock.acquire(timeout=0.5):
        with _bootstrap_lock:
            stale_map = _bootstrap_cache["tld_to_urls"]
            if stale_map is not None:
                return "ok", stale_map, 0
        return "timeout", None, 0

    try:
        # Re-check cache after acquiring single-flight lock.
        now = time.monotonic()
        with _bootstrap_lock:
            cached_map = _bootstrap_cache["tld_to_urls"]
            fetched_at = _bootstrap_cache["fetched_at"]
            if (
                not force_refresh
                and cached_map is not None
                and (now - fetched_at) < BOOTSTRAP_CACHE_TTL_SECONDS
            ):
                return "ok", cached_map, 0

        # Bound bootstrap fetch so room remains for the authoritative RDAP query.
        bootstrap_deadline = deadline
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                if cached_map is not None:
                    return "ok", cached_map, 0
                return "timeout", None, 0
            # Cap bootstrap at 60% of remaining time when cold so the domain
            # lookup still has a chance to run inside the same tool budget.
            bootstrap_deadline = min(
                deadline,
                time.monotonic() + max(0.5, remaining * 0.6),
            )

        status, data = _bounded_https_get_json(
            IANA_RDAP_BOOTSTRAP_URL,
            max_bytes=MAX_BOOTSTRAP_BYTES,
            connect_timeout=BOOTSTRAP_CONNECT_TIMEOUT,
            read_timeout=BOOTSTRAP_READ_TIMEOUT,
            deadline=bootstrap_deadline,
        )

        if status != "ok" or data is None:
            # Reuse stale bootstrap cache if refresh fails.
            if cached_map is not None:
                return "ok", cached_map, 1
            return status, None, 1

        tld_map = _parse_bootstrap_data(data)
        if tld_map is None:
            if cached_map is not None:
                return "ok", cached_map, 1
            return "malformed_response", None, 1

        with _bootstrap_lock:
            _bootstrap_cache["fetched_at"] = time.monotonic()
            _bootstrap_cache["tld_to_urls"] = tld_map

        return "ok", tld_map, 1
    finally:
        _bootstrap_load_lock.release()


def _find_rdap_base_url(
    registrable_domain: str,
    tld_map: dict[str, list[str]],
) -> str | None:
    """Find the authoritative HTTPS RDAP base URL for the domain's TLD."""
    parts = registrable_domain.lower().split(".")
    if len(parts) < 2:
        return None

    tld = parts[-1]
    urls = tld_map.get(tld)
    if not urls:
        return None

    return urls[0]


def _extract_registrar(entities: object) -> tuple[str | None, bool]:
    """
    Extract registrar name from RDAP entities list.
    Returns (registrar_name, is_redacted).
    """
    if not isinstance(entities, list):
        return None, False

    for entity in entities:
        if not isinstance(entity, dict):
            continue

        roles = entity.get("roles")
        if not isinstance(roles, list):
            continue

        if not any(
            isinstance(role, str) and role.lower() == "registrar"
            for role in roles
        ):
            continue

        vcard = entity.get("vcardArray")
        if (
            isinstance(vcard, list)
            and len(vcard) == 2
            and isinstance(vcard[1], list)
        ):
            for prop in vcard[1]:
                if (
                    isinstance(prop, list)
                    and len(prop) >= 4
                    and isinstance(prop[0], str)
                    and prop[0].lower() == "fn"
                    and isinstance(prop[3], str)
                    and prop[3].strip()
                ):
                    value = prop[3].strip()
                    if "redacted" in value.lower():
                        return None, True
                    return value, False

        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip(), False

        return None, True

    return None, False


def _detect_redacted_fields(rdap_data: dict) -> list[str]:
    """Collect field names explicitly flagged as redacted in RDAP."""
    redacted_fields: list[str] = []

    redacted = rdap_data.get("redacted")
    if isinstance(redacted, list):
        for entry in redacted:
            if isinstance(entry, dict):
                name = entry.get("name")
                if isinstance(name, dict):
                    label = name.get("type") or name.get("description")
                    if isinstance(label, str) and label.strip():
                        redacted_fields.append(label.strip())
                elif isinstance(name, str) and name.strip():
                    redacted_fields.append(name.strip())

    remarks = rdap_data.get("remarks")
    if isinstance(remarks, list):
        for remark in remarks:
            if not isinstance(remark, dict):
                continue
            title = str(remark.get("title", "")).lower()
            desc = " ".join(
                str(line)
                for line in remark.get("description", [])
                if isinstance(line, str)
            ).lower()
            if "redact" in title or "redacted for privacy" in desc:
                if "contact_data" not in redacted_fields:
                    redacted_fields.append("contact_data")

    return redacted_fields


def _parse_rdap_response(
    registrable_domain: str,
    rdap_base_url: str,
    rdap_data: dict,
    now_utc: datetime | None = None,
) -> dict:
    """Extract normalized domain intelligence fields from validated RDAP JSON."""
    if now_utc is None:
        now_utc = datetime.now(timezone.utc)

    # Extract event dates.
    registration_dt = None
    last_updated_dt = None
    expiration_dt = None

    events = rdap_data.get("events")
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).strip().lower()
            event_dt = _parse_iso_datetime(event.get("eventDate"))
            if event_dt is None:
                continue

            if action == "registration" and registration_dt is None:
                registration_dt = event_dt
            elif action in (
                "last changed",
                "last update of rdap database",
            ) and (last_updated_dt is None or event_dt > last_updated_dt):
                last_updated_dt = event_dt
            elif action == "expiration" and expiration_dt is None:
                expiration_dt = event_dt

    # Extract registrar.
    registrar, registrar_redacted = _extract_registrar(
        rdap_data.get("entities")
    )

    # Extract domain statuses.
    raw_status = rdap_data.get("status")
    domain_status = [
        item.strip()
        for item in raw_status
        if isinstance(item, str) and item.strip()
    ] if isinstance(raw_status, list) else []

    # Timezone-aware UTC age & expiration calculations.
    age_days = None
    is_newly_registered = None
    if registration_dt is not None:
        age_days = max(0, (now_utc - registration_dt).days)
        is_newly_registered = age_days < NEW_DOMAIN_THRESHOLD_DAYS

    days_until_expiration = None
    date_expired = False
    if expiration_dt is not None:
        days_until_expiration = (expiration_dt - now_utc).days
        date_expired = expiration_dt < now_utc

    status_indicates_expired = any(
        any(keyword in status.lower() for keyword in _EXPIRED_STATUS_KEYWORDS)
        for status in domain_status
        if status.lower() != "autorenewperiod"
    )
    is_expired = None
    if expiration_dt is not None or status_indicates_expired:
        is_expired = bool(date_expired or status_indicates_expired)

    # Track missing and redacted fields.
    missing_fields = []
    if registrar is None:
        missing_fields.append("registrar")
    if registration_dt is None:
        missing_fields.append("registration_date")
    if last_updated_dt is None:
        missing_fields.append("last_updated_date")
    if expiration_dt is None:
        missing_fields.append("expiration_date")
    if not domain_status:
        missing_fields.append("domain_status")

    redacted_fields = _detect_redacted_fields(rdap_data)
    if registrar_redacted and "registrar" not in redacted_fields:
        redacted_fields.append("registrar")

    return {
        "tool": "domain_intelligence",
        "status": "success",
        "registrable_domain": registrable_domain,
        "rdap_endpoint": rdap_base_url,
        "registrar": registrar,
        "registration_date": (
            registration_dt.isoformat() if registration_dt else None
        ),
        "last_updated_date": (
            last_updated_dt.isoformat() if last_updated_dt else None
        ),
        "expiration_date": (
            expiration_dt.isoformat() if expiration_dt else None
        ),
        "age_days": age_days,
        "days_until_expiration": days_until_expiration,
        "new_domain_threshold_days": NEW_DOMAIN_THRESHOLD_DAYS,
        "is_newly_registered": is_newly_registered,
        "is_expired": is_expired,
        "domain_status": domain_status,
        "missing_fields": missing_fields,
        "redacted_fields": redacted_fields,
        "retrieved_at": now_utc.isoformat(),
        "message": (
            "Domain registration metadata retrieved via authoritative RDAP."
        ),
        "investigation_note": (
            "Only RDAP registration metadata was queried. "
            "No website content was requested."
        ),
    }


# --------------------------------------------------
# PUBLIC TOOL ENTRYPOINT
# --------------------------------------------------

def investigate_domain_intelligence(
    url: str,
    deadline: float | None = None,
    max_requests: int | None = None,
) -> dict:
    """
    Query authoritative RDAP registration metadata for a URL's
    registrable domain using IANA RDAP DNS bootstrap.

    Never fetches or renders the target website.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    normalized = normalize_url(url)
    parsed = urlsplit(normalized)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("URL hostname could not be determined.")

    registrable_domain = extract_registrable_domain(hostname)

    if not registrable_domain:
        return {
            "tool": "domain_intelligence",
            "status": "skipped",
            "hostname": hostname,
            "registrable_domain": None,
            "external_requests_made": 0,
            "message": (
                "Domain registration lookup was skipped because the hostname "
                "is an IP address or does not have a valid registrable domain."
            ),
        }

    # Check whether any external request budget remains.
    if max_requests is not None and max_requests <= 0:
        return {
            "tool": "domain_intelligence",
            "status": "unavailable",
            "registrable_domain": registrable_domain,
            "external_requests_made": 0,
            "message": (
                "External request budget exhausted before RDAP lookup could start."
            ),
        }

    # Step 1: Discover authoritative RDAP base URL from IANA bootstrap.
    bootstrap_result = _load_rdap_bootstrap(deadline=deadline)
    if len(bootstrap_result) == 3:
        bootstrap_status, tld_map, bootstrap_requests = bootstrap_result
    else:
        # Backward compatibility for tests mocking a 2-tuple return value.
        bootstrap_status, tld_map = bootstrap_result
        bootstrap_requests = 0

    requests_made = bootstrap_requests

    if bootstrap_status != "ok" or tld_map is None:
        return {
            "tool": "domain_intelligence",
            "status": bootstrap_status,
            "registrable_domain": registrable_domain,
            "external_requests_made": requests_made,
            "message": (
                "IANA RDAP bootstrap data could not be retrieved "
                f"({bootstrap_status})."
            ),
        }

    rdap_base_url = _find_rdap_base_url(registrable_domain, tld_map)
    if not rdap_base_url:
        return {
            "tool": "domain_intelligence",
            "status": "unavailable",
            "registrable_domain": registrable_domain,
            "external_requests_made": requests_made,
            "message": (
                "No authoritative HTTPS RDAP endpoint was found in IANA "
                "bootstrap for this domain's TLD."
            ),
        }

    # Enforce remaining request budget before querying authoritative RDAP server.
    if max_requests is not None and requests_made >= max_requests:
        return {
            "tool": "domain_intelligence",
            "status": "unavailable",
            "registrable_domain": registrable_domain,
            "rdap_endpoint": rdap_base_url,
            "external_requests_made": requests_made,
            "message": (
                "External request budget exhausted after RDAP bootstrap refresh."
            ),
        }

    # Step 2: Query authoritative RDAP server for the registrable domain.
    query_url = f"{rdap_base_url}domain/{quote(registrable_domain, safe='')}"
    requests_made += 1
    rdap_status, rdap_data = _bounded_https_get_json(
        query_url,
        max_bytes=MAX_RDAP_RESPONSE_BYTES,
        deadline=deadline,
    )

    if rdap_status != "ok" or rdap_data is None:
        status_messages = {
            "not_found": "Domain was not found in the authoritative RDAP registry.",
            "rate_limited": "RDAP lookup was rate limited by the registry.",
            "timeout": "RDAP lookup timed out.",
            "malformed_response": "RDAP registry returned an invalid or oversized response.",
            "unavailable": "RDAP registry is currently unavailable.",
        }
        return {
            "tool": "domain_intelligence",
            "status": rdap_status,
            "registrable_domain": registrable_domain,
            "rdap_endpoint": rdap_base_url,
            "external_requests_made": requests_made,
            "message": status_messages.get(
                rdap_status,
                "RDAP lookup could not be completed.",
            ),
        }

    # Step 3: Parse and normalize RDAP metadata.
    parsed_result = _parse_rdap_response(
        registrable_domain=registrable_domain,
        rdap_base_url=rdap_base_url,
        rdap_data=rdap_data,
    )
    parsed_result["external_requests_made"] = requests_made
    return parsed_result
