import ipaddress
import socket
import ssl
from urllib.parse import urlsplit

from src.risk_engine.dns_investigator import investigate_dns
from src.url_detection.url_normalizer import normalize_url

TLS_TIMEOUT = 3.5
ALLOWED_PORT = 443


def _certificate_name_to_string(name):
    """Convert certificate subject/issuer tuples into readable text."""
    if not name:
        return None

    parts = []

    for group in name:
        for key, value in group:
            parts.append(f"{key}={value}")

    return ", ".join(parts)


def investigate_tls(
    url: str,
    resolved_ips: list[dict] | None = None,
    timeout: float = TLS_TIMEOUT,
) -> dict:
    """
    Inspect an HTTPS certificate using a pinned public IP.

    - HTTPS only.
    - Port 443 only.
    - Reuses already-resolved DNS records when provided (`resolved_ips`) to
      avoid repeating slow DNS resolution, while ALWAYS re-validating every
      returned IP address is global/public before connecting.
    - Pins connection directly to the validated IP (DNS rebinding protection).
    - Uses original hostname for TLS SNI, certificate chain, and hostname verification.
    - No HTTP requests or webpage downloads.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    try:
        normalized = normalize_url(url)
        parsed = urlsplit(normalized)

        hostname = parsed.hostname

        if not hostname:
            raise ValueError("URL hostname could not be determined.")

        if parsed.scheme != "https":
            return {
                "tool": "tls_investigator",
                "status": "skipped",
                "external_requests_made": 0,
                "message": "TLS investigation requires HTTPS.",
            }

        if parsed.username is not None or parsed.password is not None:
            return {
                "tool": "tls_investigator",
                "status": "blocked",
                "external_requests_made": 0,
                "message": "URLs containing embedded credentials are not allowed.",
            }

        port = parsed.port or 443

        if port != ALLOWED_PORT:
            return {
                "tool": "tls_investigator",
                "status": "blocked",
                "external_requests_made": 0,
                "message": "Only HTTPS connections on port 443 are allowed.",
            }

        # Reuse validated DNS evidence from the same investigation when available;
        # otherwise perform a single DNS resolution.
        reused_dns = False
        if isinstance(resolved_ips, list) and resolved_ips:
            ip_addresses = resolved_ips
            reused_dns = True
        else:
            dns_result = investigate_dns(url)

            if dns_result.get("status") != "success":
                return {
                    "tool": "tls_investigator",
                    "status": "failed",
                    "hostname": hostname,
                    "external_requests_made": dns_result.get("external_requests_made", 0),
                    "message": "DNS investigation failed. TLS connection was not attempted.",
                }

            ip_addresses = dns_result.get("ip_addresses", [])

        if not ip_addresses:
            return {
                "tool": "tls_investigator",
                "status": "failed",
                "hostname": hostname,
                "external_requests_made": 0 if reused_dns else 2,
                "message": "No IP addresses were available for TLS inspection.",
            }

        # Reject the connection if ANY returned address is invalid or non-public.
        validated_ips: list[str] = []
        for item in ip_addresses:
            address = item.get("address") if isinstance(item, dict) else None
            if not address:
                return {
                    "tool": "tls_investigator",
                    "status": "blocked",
                    "hostname": hostname,
                    "external_requests_made": 0,
                    "message": "DNS returned an invalid IP address.",
                }

            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                return {
                    "tool": "tls_investigator",
                    "status": "blocked",
                    "hostname": hostname,
                    "external_requests_made": 0,
                    "message": "DNS returned an invalid IP address.",
                }

            if not ip.is_global:
                return {
                    "tool": "tls_investigator",
                    "status": "blocked",
                    "hostname": hostname,
                    "external_requests_made": 0,
                    "message": (
                        "DNS returned a non-public IP address. "
                        "TLS connection was blocked."
                    ),
                }

            validated_ips.append(str(ip))

        # Prefer IPv4 first when available (often faster/more reliable on dual-stack hosts),
        # while always staying pinned to a validated public IP.
        ipv4_candidates = [
            addr for addr in validated_ips if ipaddress.ip_address(addr).version == 4
        ]
        selected_ip = ipv4_candidates[0] if ipv4_candidates else validated_ips[0]

        context = ssl.create_default_context()
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True

        effective_timeout = max(0.5, min(float(timeout), TLS_TIMEOUT))
        tls_requests_made = 1 if reused_dns else 3  # 1 TLS (+ 2 DNS if not reused)

        with socket.create_connection(
            (selected_ip, ALLOWED_PORT),
            timeout=effective_timeout,
        ) as raw_socket:

            with context.wrap_socket(
                raw_socket,
                server_hostname=hostname,
            ) as tls_socket:

                certificate = tls_socket.getpeercert()

                if not certificate:
                    return {
                        "tool": "tls_investigator",
                        "status": "failed",
                        "hostname": hostname,
                        "external_requests_made": tls_requests_made,
                        "message": "No peer certificate was returned.",
                    }

                subject = _certificate_name_to_string(
                    certificate.get("subject")
                )

                issuer = _certificate_name_to_string(
                    certificate.get("issuer")
                )

                san_entries = certificate.get("subjectAltName", [])

                subject_alt_names = [
                    value
                    for entry_type, value in san_entries
                    if entry_type == "DNS"
                ]

                return {
                    "tool": "tls_investigator",
                    "status": "success",
                    "hostname": hostname,
                    "connected_ip": selected_ip,
                    "port": ALLOWED_PORT,
                    "reused_validated_dns": reused_dns,
                    "external_requests_made": tls_requests_made,
                    "certificate": {
                        "subject": subject,
                        "issuer": issuer,
                        "not_before": certificate.get("notBefore"),
                        "not_after": certificate.get("notAfter"),
                        "subject_alt_names": subject_alt_names,
                    },
                    "certificate_valid": True,
                    "hostname_verified": True,
                    "chain_verified": True,
                    "message": "TLS certificate successfully verified.",
                    "investigation_note": (
                        "Only a TLS handshake was performed. "
                        "No webpage content was requested."
                    ),
                }

    except ssl.SSLCertVerificationError:
        return {
            "tool": "tls_investigator",
            "status": "failed",
            "hostname": hostname if "hostname" in locals() else None,
            "certificate_valid": False,
            "external_requests_made": 1,
            "message": (
                "TLS certificate verification failed. "
                "The certificate may be expired, untrusted, "
                "or invalid for this hostname."
            ),
        }

    except (socket.timeout, TimeoutError):
        return {
            "tool": "tls_investigator",
            "status": "failed",
            "hostname": hostname if "hostname" in locals() else None,
            "external_requests_made": 1,
            "message": "TLS connection timed out.",
        }

    except (OSError, ssl.SSLError):
        return {
            "tool": "tls_investigator",
            "status": "failed",
            "hostname": hostname if "hostname" in locals() else None,
            "external_requests_made": 1,
            "message": "TLS connection or certificate inspection failed.",
        }

    except ValueError:
        raise

    except Exception:
        return {
            "tool": "tls_investigator",
            "status": "failed",
            "hostname": hostname if "hostname" in locals() else None,
            "external_requests_made": 1,
            "message": "Unexpected TLS investigation error.",
        }
