from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from src.risk_engine.domain_intelligence import (
    _parse_bootstrap_data,
    _parse_rdap_response,
    extract_registrable_domain,
    investigate_domain_intelligence,
)


def test_registrable_domain_extraction():
    assert extract_registrable_domain("www.google.com") == "google.com"
    assert extract_registrable_domain("www.example.co.uk") == "example.co.uk"
    assert extract_registrable_domain("sub.example.gov.in") == "example.gov.in"
    assert extract_registrable_domain("192.168.1.1") is None
    assert extract_registrable_domain("localhost") is None
    print("Registrable domain extraction test passed.")


def test_bootstrap_validation_https_only():
    data = {
        "services": [
            [["com", "net"], ["http://insecure.example/", "https://rdap.verisign.com/com/v1/"]],
            [["bad"], ["http://only-http.example/"]],
        ]
    }
    parsed = _parse_bootstrap_data(data)
    assert parsed is not None
    assert parsed["com"] == ["https://rdap.verisign.com/com/v1/"]
    assert "bad" not in parsed
    print("Bootstrap HTTPS-only validation test passed.")


def test_parse_newly_registered_domain():
    now = datetime(2026, 12, 22, tzinfo=timezone.utc)
    reg = (now - timedelta(days=5)).isoformat()
    exp = (now + timedelta(days=360)).isoformat()
    rdap = {
        "ldhName": "fresh-test.com",
        "events": [
            {"eventAction": "registration", "eventDate": reg},
            {"eventAction": "expiration", "eventDate": exp},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
            }
        ],
        "status": ["client transfer prohibited"],
    }
    result = _parse_rdap_response(
        "fresh-test.com",
        "https://rdap.verisign.com/com/v1/",
        rdap,
        now_utc=now,
    )
    assert result["status"] == "success"
    assert result["age_days"] == 5
    assert result["is_newly_registered"] is True
    assert result["is_expired"] is False
    assert result["registrar"] == "Example Registrar Inc."
    print("Newly registered domain parse test passed.")


def test_parse_missing_and_redacted_fields():
    now = datetime(2026, 12, 22, tzinfo=timezone.utc)
    rdap = {
        "ldhName": "private-test.com",
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]],
            }
        ],
        "redacted": [{"name": {"type": "Registrant Name"}}],
    }
    result = _parse_rdap_response(
        "private-test.com",
        "https://rdap.example/",
        rdap,
        now_utc=now,
    )
    assert result["registrar"] is None
    assert "registrar" in result["missing_fields"]
    assert "registration_date" in result["missing_fields"]
    assert "registrar" in result["redacted_fields"]
    assert "Registrant Name" in result["redacted_fields"]
    print("Missing & redacted fields parse test passed.")


def test_ip_literal_skipped():
    result = investigate_domain_intelligence("http://192.168.1.10/login")
    assert result["status"] == "skipped"
    assert result["registrable_domain"] is None
    print("IP literal skip test passed.")


@patch("src.risk_engine.domain_intelligence._bounded_https_get_json")
@patch("src.risk_engine.domain_intelligence._load_rdap_bootstrap")
def test_graceful_rdap_statuses(mock_bootstrap, mock_get):
    mock_bootstrap.return_value = ("ok", {"com": ["https://rdap.verisign.com/com/v1/"]})
    for expected in ("not_found", "rate_limited", "timeout", "malformed_response", "unavailable"):
        mock_get.return_value = (expected, None)
        res = investigate_domain_intelligence("https://www.example.com")
        assert res["status"] == expected
        assert res["registrable_domain"] == "example.com"
    print("Graceful RDAP status handling test passed.")


def test_invalid_url_rejected():
    try:
        investigate_domain_intelligence("")
        assert False, "Empty URL should raise ValueError."
    except ValueError:
        pass
    print("Invalid URL rejection test passed.")


@patch("src.risk_engine.domain_intelligence._bounded_https_get_json")
@patch("src.risk_engine.domain_intelligence._load_rdap_bootstrap")
def test_external_request_accounting_and_max_requests(mock_bootstrap, mock_get):
    # Cold bootstrap (1 req) + domain query (1 req) = 2
    mock_bootstrap.return_value = (
        "ok",
        {"com": ["https://rdap.verisign.com/com/v1/"]},
        1,
    )
    mock_get.return_value = ("ok", {"ldhName": "example.com", "status": ["active"]})
    res = investigate_domain_intelligence("https://www.example.com")
    assert res["status"] == "success"
    assert res["external_requests_made"] == 2

    # If max_requests=1 and bootstrap consumed 1, domain query must NOT run.
    mock_get.reset_mock()
    res_capped = investigate_domain_intelligence(
        "https://www.example.com",
        max_requests=1,
    )
    assert res_capped["status"] == "unavailable"
    assert res_capped["external_requests_made"] == 1
    assert mock_get.call_count == 0

    # If max_requests=0, neither bootstrap nor domain query runs.
    mock_bootstrap.reset_mock()
    res_zero = investigate_domain_intelligence(
        "https://www.example.com",
        max_requests=0,
    )
    assert res_zero["status"] == "unavailable"
    assert res_zero["external_requests_made"] == 0
    assert mock_bootstrap.call_count == 0
    print("External request accounting and cap test passed.")


def test_expired_deadline_stops_immediately():
    import time
    past_deadline = time.monotonic() - 1.0
    from src.risk_engine.domain_intelligence import _bounded_https_get_json
    status, data = _bounded_https_get_json(
        "https://data.iana.org/rdap/dns.json",
        max_bytes=1024,
        deadline=past_deadline,
    )
    assert status == "timeout"
    assert data is None
    print("Expired deadline cooperative stop test passed.")


if __name__ == "__main__":
    test_registrable_domain_extraction()
    test_bootstrap_validation_https_only()
    test_parse_newly_registered_domain()
    test_parse_missing_and_redacted_fields()
    test_ip_literal_skipped()
    test_graceful_rdap_statuses()
    test_invalid_url_rejected()
    test_external_request_accounting_and_max_requests()
    test_expired_deadline_stops_immediately()
    print("\nAll domain intelligence tests passed!")
