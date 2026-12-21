
import re
from urllib.parse import urlsplit

from src.url_detection.url_normalizer import normalize_url


# Matches:
# https://example.com/path
# http://example.com
# www.example.com/login
# example.com/login


URL_PATTERN = re.compile(
    r"""
    \b
    (?:
        https?://
        |
        www\.
    )
    [^\s<>"'`]+
    |
    (?<![@\w])
    (?:
        [a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?
        \.
    )+
    [a-z]{2,}
    (?::\d{1,5})?
    (?:/[^\s<>"'`]*)?
    """,
    flags=re.IGNORECASE | re.VERBOSE
)



TRAILING_PUNCTUATION = ".,!?;:)]}\"'"


def extract_urls(text: str, max_urls: int = 20) -> list[str]:
    if not isinstance(text, str):
        raise ValueError("Input must be a string.")

    if not text.strip():
        return []

    candidates = []
    seen = set()

    for match in URL_PATTERN.finditer(text):
        candidate = match.group().strip().rstrip(TRAILING_PUNCTUATION)

        if not candidate:
            continue

        # Add a scheme only when the extracted URL has none.
        if not candidate.lower().startswith(("http://", "https://")):
            candidate = "https://" + candidate

        try:
            # Use normalization only for validation and deduplication.
            normalized = normalize_url(candidate)
            parsed = urlsplit(normalized)

            if parsed.scheme not in ("http", "https"):
                continue

            if not parsed.hostname:
                continue

            _ = parsed.port

            # Deduplicate canonical equivalents, but preserve the
            # original URL representation for Random Forest inference.
            if normalized not in seen:
                seen.add(normalized)
                candidates.append(candidate)

        except (ValueError, UnicodeError):
            continue

        if len(candidates) >= max_urls:
            break

    return candidates