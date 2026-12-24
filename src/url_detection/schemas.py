
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, validator


class URLRequest(BaseModel):
    url: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="URL to analyse for phishing"
    )

    @validator("url")
    def validate_url(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("URL cannot be empty.")

        try:
            parsed = urlsplit(value)

            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError(
                    "URL must start with http:// or https://."
                )

            if not parsed.hostname:
                raise ValueError(
                    "URL must contain a valid hostname."
                )

            # Validate the port if supplied.
            _ = parsed.port

        except ValueError as error:
            raise ValueError(f"Invalid URL: {error}")

        return value


class URLResponse(BaseModel):
    url: str
    prediction: str
    phishing_probability: float
    threshold: float

    # Threat intelligence evidence
    threat_intel_verdict: str = "not_checked"
    threat_intel_status: str = "not_checked"
    threat_type: str | None = None
    threat_intel_sources: list[dict] = Field(default_factory=list)
    exact_match: bool = False
    confirmed_match: bool = False
    domain_match_count: int = 0
    # Optional agentic evidence; null when no deeper investigation was needed.
    investigation_triggered: bool = False
    investigation: dict | None = None
    hybrid_decision: dict | None = None
