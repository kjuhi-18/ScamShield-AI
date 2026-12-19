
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
                raise ValueError("URL must start with http:// or https://.")

            if not parsed.hostname:
                raise ValueError("URL must contain a valid hostname.")

            # Validate the port if one is supplied.
            _ = parsed.port

        except ValueError as error:
            raise ValueError(f"Invalid URL: {error}")

        return value


class URLResponse(BaseModel):
    url: str
    prediction: str
    phishing_probability: float
    threshold: float
