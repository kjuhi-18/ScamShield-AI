import os
from unittest.mock import patch

from src.risk_engine.reputation_enrichment import (
    _lookup_cache,
    _sanitize_url_for_third_party,
    investigate_reputation,
)


def test_sanitize_strips_query_fragment_and_credentials():
    raw = "https://user:pass@www.example.com/reset?token=secret123#frag"
    sanitized = _sanitize_url_for_third_party(raw)
    assert "token=" not in sanitized
    assert "secret123" not in sanitized
    assert "user" not in sanitized
    assert "pass" not in sanitized
    assert "#frag" not in sanitized
    assert sanitized == "https://www.example.com/"
    print("Privacy sanitization test passed.")


def test_deferred_when_no_api_keys():
    with patch.dict(
        os.environ,
        {"VIRUSTOTAL_API_KEY": "", "GOOGLE_SAFE_BROWSING_API_KEY": ""},
        clear=False,
    ):
        res = investigate_reputation("https://www.example.com/login?sid=abc")
        assert res["tool"] == "reputation_enrichment"
        assert res["status"] == "deferred"
        assert res["sources"] == []
        assert "sid=abc" not in res["sanitized_indicator"]
    print("Deferred reputation enrichment test passed.")


@patch("src.risk_engine.reputation_enrichment._query_google_safe_browsing")
@patch("src.risk_engine.reputation_enrichment._query_virustotal_domain")
def test_sources_kept_separate_and_cached(mock_vt, mock_gsb):
    _lookup_cache.clear()
    mock_vt.return_value = {
        "source": "virustotal_domain_api",
        "status": "success",
        "verification_status": "third_party_unverified",
        "verdict_signal": "flagged",
        "engine_counts": {"malicious": 2, "suspicious": 0, "harmless": 50, "undetected": 10},
        "summary": "VirusTotal reported 2 malicious detections.",
    }
    mock_gsb.return_value = {
        "source": "google_safe_browsing_v4",
        "status": "success",
        "verification_status": "third_party_unverified",
        "verdict_signal": "no_flags",
        "threat_types": [],
        "match_count": 0,
        "summary": "Google Safe Browsing returned no matches.",
    }

    with patch.dict(
        os.environ,
        {
            "VIRUSTOTAL_API_KEY": "fake-vt-key",
            "GOOGLE_SAFE_BROWSING_API_KEY": "fake-gsb-key",
        },
        clear=False,
    ):
        first = investigate_reputation("https://example.org/path?secret=1")
        assert first["status"] == "success"
        assert first["any_source_flagged"] is True
        assert len(first["sources"]) == 2
        assert first["cache_hit"] is False

        second = investigate_reputation("https://example.org/path?secret=2")
        assert second["cache_hit"] is True
        assert mock_vt.call_count == 1
        assert mock_gsb.call_count == 1
    print("Separate sources & caching test passed.")


if __name__ == "__main__":
    test_sanitize_strips_query_fragment_and_credentials()
    test_deferred_when_no_api_keys()
    test_sources_kept_separate_and_cached()
    print("\nAll reputation enrichment tests passed!")
