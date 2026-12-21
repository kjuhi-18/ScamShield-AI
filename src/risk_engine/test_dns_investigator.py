
from unittest.mock import patch, MagicMock

from src.risk_engine.dns_investigator import investigate_dns


def test_public_ip_detection():
    mock_answer = MagicMock()
    mock_answer.__str__.return_value = "142.250.183.68"

    with patch(
        "src.risk_engine.dns_investigator.dns.resolver.Resolver.resolve"
    ) as mock_resolve:

        mock_resolve.side_effect = [
            [mock_answer],
            Exception("No AAAA records")
        ]

        result = investigate_dns("https://example.com")

    assert result["status"] == "success"
    assert result["public_ip_count"] == 1
    assert result["ip_addresses"][0]["is_global"] is True

    print("Public IP detection passed.")


def test_private_ip_detection():
    result = investigate_dns("http://192.168.1.10/login")

    assert result["is_ip_address"] is True
    assert result["public_ip_count"] == 0
    assert result["non_public_ip_count"] == 1

    print("Private IP detection passed.")


def test_loopback_ip_detection():
    result = investigate_dns("http://127.0.0.1")

    assert result["ip_addresses"][0]["is_loopback"] is True
    assert result["public_ip_count"] == 0

    print("Loopback IP detection passed.")


def test_invalid_url():
    try:
        investigate_dns("")

        assert False, "Empty URL should be rejected."

    except ValueError:
        pass

    print("Invalid URL validation passed.")


def test_dns_failure():
    with patch(
        "src.risk_engine.dns_investigator.dns.resolver.Resolver.resolve"
    ) as mock_resolve:

        mock_resolve.side_effect = Exception("DNS failure")

        result = investigate_dns("https://example.com")

    assert result["status"] == "failed"
    assert result["dns_resolved"] is False

    print("DNS failure handling passed.")


if __name__ == "__main__":
    test_public_ip_detection()
    test_private_ip_detection()
    test_loopback_ip_detection()
    test_invalid_url()
    test_dns_failure()

    print("\nAll DNS investigation tests passed!")
