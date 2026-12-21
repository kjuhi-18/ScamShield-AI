
import hashlib
from urllib.parse import urlsplit, urlunsplit


def normalize_url(url: str) -> str:
    """
    Normalize a URL for consistent threat-intelligence matching.

    Preserves paths, query parameters, and fragments to avoid
    incorrectly merging distinct URLs.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL cannot be empty.")

    url = url.strip()

    # Add a default scheme when one is missing.
    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()

        if scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        if not parsed.hostname:
            raise ValueError("Invalid URL: hostname is missing.")

        # Normalize hostname.
        hostname = parsed.hostname.rstrip(".").lower()

        if not hostname:
            raise ValueError("Invalid hostname.")

        # Convert internationalized domain names.
        if ":" not in hostname:
            hostname = hostname.encode("idna").decode("ascii")

        # Validate port.
        try:
            port = parsed.port
        except ValueError:
            raise ValueError("Invalid port in URL.")

        # Remove default ports.
        if port == 80 and scheme == "http":
            port = None
        elif port == 443 and scheme == "https":
            port = None

        # Preserve user information if present.
        username = parsed.username
        password = parsed.password

        userinfo = ""

        if username is not None:
            userinfo = username
            if password is not None:
                userinfo += ":" + password
            userinfo += "@"

        # IPv6 hostnames need brackets.
        if ":" in hostname:
            hostname = f"[{hostname}]"

        netloc = userinfo + hostname

        if port is not None:
            netloc += f":{port}"

        # An empty path and "/" are equivalent for HTTP requests.
        path = parsed.path or "/"

        normalized = urlunsplit((
            scheme,
            netloc,
            path,
            parsed.query,
            parsed.fragment
        ))

        return normalized

    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Could not normalize URL: {exc}")


def extract_domain(url: str) -> str:
    """Extract the normalized hostname from a URL."""

    normalized = normalize_url(url)
    hostname = urlsplit(normalized).hostname

    return hostname.lower()


def generate_url_hash(url: str) -> str:
    """Generate SHA-256 hash of the normalized URL."""

    normalized = normalize_url(url)

    return hashlib.sha256(
        normalized.encode("utf-8")
    ).hexdigest()


def prepare_url_indicator(url: str) -> dict:
    """
    Prepare a URL for storage in the threat-intelligence database.
    """

    normalized = normalize_url(url)

    return {
        "url": url.strip(),
        "normalized_url": normalized,
        "url_hash": generate_url_hash(normalized),
        "domain": extract_domain(normalized)
    }
