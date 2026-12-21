
from src.url_detection.url_extractor import extract_urls


def test_multiple_urls():
    message = """
    Your account is blocked.
    Visit https://example.com/login
    or www.fakebank.com/verify
    """

    urls = extract_urls(message)

    assert len(urls) == 2
    assert "https://example.com/login" in urls
    assert "https://www.fakebank.com/verify" in urls


def test_duplicate_urls():
    message = """
    https://example.com
    https://example.com/
    """

    urls = extract_urls(message)

    assert len(urls) == 1


def test_no_urls():
    message = "Your account has been credited successfully."

    assert extract_urls(message) == []


def test_url_with_punctuation():
    message = "Click here: https://example.com/login."

    urls = extract_urls(message)

    assert urls == ["https://example.com/login"]


def test_bare_domain():
    message = "Visit example.com/login to verify your account."

    urls = extract_urls(message)

    assert urls == ["https://example.com/login"]


def test_email_address_not_extracted():
    message = "Contact support@example.com for assistance."

    urls = extract_urls(message)

    assert urls == []


def test_max_urls():
    message = " ".join(
        f"https://site{i}.com" for i in range(25)
    )

    urls = extract_urls(message, max_urls=20)

    assert len(urls) == 20


if __name__ == "__main__":
    test_multiple_urls()
    test_duplicate_urls()
    test_no_urls()
    test_url_with_punctuation()
    test_bare_domain()
    test_email_address_not_extracted()
    test_max_urls()

    print("All URL extraction tests passed!")
