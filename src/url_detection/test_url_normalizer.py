
from src.url_detection.url_normalizer import (
    normalize_url,
    extract_domain,
    generate_url_hash,
    prepare_url_indicator
)


test_urls = [
    "HTTPS://GOOGLE.COM",
    "https://google.com/",
    "https://google.com:443/search?q=test",
    "http://example.com/login",
    "https://example.com/login",
    "https://example.com/verify?id=123",
    "https://example.com/verify?id=456",
    "https://bücher.de"
]


for url in test_urls:
    print("\nOriginal URL:", url)

    try:
        result = prepare_url_indicator(url)

        print("Normalized:", result["normalized_url"])
        print("Domain:", result["domain"])
        print("SHA-256:", result["url_hash"])

    except ValueError as error:
        print("Error:", error)


# Verify equivalent URL normalization.
url1 = normalize_url("HTTPS://GOOGLE.COM")
url2 = normalize_url("https://google.com/")

assert url1 == url2

# Different paths must produce different hashes.
hash1 = generate_url_hash("https://example.com/login")
hash2 = generate_url_hash("https://example.com/account")

assert hash1 != hash2

# Different query parameters must produce different hashes.
hash3 = generate_url_hash("https://example.com/login?id=1")
hash4 = generate_url_hash("https://example.com/login?id=2")

assert hash3 != hash4

print("\nAll URL normalization tests passed!")
