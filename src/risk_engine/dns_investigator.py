from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import ipaddress

import dns.exception
import dns.resolver

from src.url_detection.url_normalizer import (
    normalize_url,
    extract_domain,
)

DNS_TIMEOUT = 2.0
DNS_LIFETIME = 3.5


def _resolve_single_record_type(
    domain: str,
    record_type: str,
    timeout: float,
    lifetime: float,
) -> tuple[list[dict], list[str], bool]:
    """
    Resolve a single DNS record type (A or AAAA).

    Returns (addresses, errors, is_nxdomain).
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = lifetime

    found: list[dict] = []
    errors: list[str] = []

    try:
        answers = resolver.resolve(domain, record_type, lifetime=lifetime)
        for answer in answers:
            address = str(answer)
            ip = ipaddress.ip_address(address)
            found.append({
                "address": address,
                "version": ip.version,
                "is_global": ip.is_global,
                "is_private": ip.is_private,
                "is_loopback": ip.is_loopback,
                "is_reserved": ip.is_reserved,
            })
        return found, errors, False

    except dns.resolver.NoAnswer:
        return found, errors, False

    except dns.resolver.NXDOMAIN:
        errors.append("Domain does not exist.")
        return found, errors, True

    except dns.resolver.NoNameservers:
        errors.append(f"No usable DNS nameservers for {record_type} lookup.")
        return found, errors, False

    except dns.exception.Timeout:
        errors.append(f"{record_type} DNS lookup timed out.")
        return found, errors, False

    except dns.exception.DNSException:
        errors.append(f"{record_type} DNS lookup failed.")
        return found, errors, False

    except OSError:
        errors.append(f"{record_type} DNS lookup failed due to a network error.")
        return found, errors, False

    except Exception:
        errors.append(f"{record_type} DNS lookup failed.")
        return found, errors, False


def investigate_dns(
    url: str,
    timeout: float = DNS_TIMEOUT,
    lifetime: float = DNS_LIFETIME,
) -> dict:
    """
    Inspect DNS A and AAAA records concurrently for a URL's hostname.

    Performs DNS resolution only.
    Does not connect to the returned IP addresses.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    normalized = normalize_url(url)
    domain = extract_domain(normalized)

    if not domain:
        raise ValueError("Could not determine URL hostname.")

    # Reject IP literals: they do not require DNS resolution.
    try:
        ip = ipaddress.ip_address(domain)

        return {
            "tool": "dns_investigator",
            "status": "success",
            "domain": domain,
            "dns_resolved": True,
            "is_ip_address": True,
            "external_requests_made": 0,
            "ip_addresses": [{
                "address": str(ip),
                "version": ip.version,
                "is_global": ip.is_global,
                "is_private": ip.is_private,
                "is_loopback": ip.is_loopback,
                "is_reserved": ip.is_reserved,
            }],
            "public_ip_count": 1 if ip.is_global else 0,
            "non_public_ip_count": 0 if ip.is_global else 1,
            "message": "Hostname is already an IP address.",
        }

    except ValueError:
        pass

    addresses: list[dict] = []
    errors: list[str] = []

    # Query A and AAAA records concurrently so a slow IPv6/IPv4 path
    # does not double total DNS resolution latency.
    executor = ThreadPoolExecutor(
        max_workers=2,
        thread_name_prefix="scamshield-dns",
    )
    futures = {}
    try:
        for record_type in ("A", "AAAA"):
            futures[record_type] = executor.submit(
                _resolve_single_record_type,
                domain,
                record_type,
                timeout,
                lifetime,
            )

        wait_budget = max(0.5, lifetime + 0.5)
        for record_type, future in futures.items():
            try:
                found, rec_errors, is_nxdomain = future.result(timeout=wait_budget)
                addresses.extend(found)
                errors.extend(rec_errors)
                if is_nxdomain:
                    break
            except FuturesTimeoutError:
                future.cancel()
                errors.append(f"{record_type} DNS lookup timed out.")
            except Exception:
                errors.append(f"{record_type} DNS lookup failed.")
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    # Remove duplicate IP addresses and error messages.
    unique_addresses = {item["address"]: item for item in addresses}
    addresses = list(unique_addresses.values())
    errors = list(dict.fromkeys(errors))

    public_count = sum(item["is_global"] for item in addresses)
    non_public_count = len(addresses) - public_count

    if addresses:
        status = "success"
        message = "DNS records retrieved successfully."
    elif errors:
        status = "failed"
        message = "DNS records could not be retrieved."
    else:
        status = "success"
        message = "No A or AAAA records were returned."

    return {
        "tool": "dns_investigator",
        "status": status,
        "domain": domain,
        "dns_resolved": bool(addresses),
        "is_ip_address": False,
        "external_requests_made": 2,
        "ip_addresses": addresses,
        "public_ip_count": public_count,
        "non_public_ip_count": non_public_count,
        "errors": errors,
        "message": message,
        "investigation_note": (
            "DNS A and AAAA records were queried concurrently without "
            "connecting to the resolved IP addresses."
        ),
    }
