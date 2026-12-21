from src.risk_engine.evidence_reconciler import (
    reconcile_investigation_evidence
)


def test_public_dns():
    evidence = [
        {
            "tool": "dns_investigator",
            "status": "success",
            "result": {
                "dns_resolved": True,
                "public_ip_count": 2,
                "non_public_ip_count": 0,
                "ip_addresses": [
                    {
                        "address": "142.250.183.68",
                        "is_global": True
                    }
                ]
            }
        }
    ]

    result = reconcile_investigation_evidence(
        "https://example.com",
        evidence,
        model_prediction="legitimate"
    )

    assert result["verdict"] == "no_known_threat_detected"
    assert result["risk_level"] == "low"
    print("Public DNS test passed.")


def test_private_dns():
    evidence = [
        {
            "tool": "dns_investigator",
            "status": "success",
            "result": {
                "dns_resolved": True,
                "public_ip_count": 0,
                "non_public_ip_count": 1,
                "ip_addresses": [
                    {
                        "address": "192.168.1.10",
                        "is_global": False,
                        "is_private": True
                    }
                ]
            }
        }
    ]

    result = reconcile_investigation_evidence(
        "https://example.com",
        evidence,
        model_prediction="legitimate"
    )

    assert result["verdict"] == "needs_review"
    assert result["risk_level"] == "moderate"
    assert result["confirmed_threat"] is False
    print("Private DNS test passed.")


def test_dns_failure():
    evidence = [
        {
            "tool": "dns_investigator",
            "status": "failed",
            "error": "DNS lookup failed."
        }
    ]

    result = reconcile_investigation_evidence(
        "https://example.com",
        evidence,
        model_prediction="legitimate"
    )

    assert result["verdict"] == "no_known_threat_detected"
    assert result["risk_level"] == "low"
    assert any("dns_investigator" in x.lower() for x in result["limitations"])
    print("DNS failure test passed.")


def test_dns_without_records():
    evidence = [
        {
            "tool": "dns_investigator",
            "status": "success",
            "result": {
                "dns_resolved": False,
                "public_ip_count": 0,
                "non_public_ip_count": 0,
                "ip_addresses": []
            }
        }
    ]

    result = reconcile_investigation_evidence(
        "https://example.com",
        evidence,
        model_prediction="legitimate"
    )

    assert result["verdict"] == "no_known_threat_detected"
    assert any("DNS did not return" in x for x in result["limitations"])
    print("DNS without records test passed.")


def test_new_domain_is_supporting_signal_only():
    evidence = [
        {
            "tool": "domain_intelligence",
            "status": "success",
            "result": {
                "status": "success",
                "age_days": 3,
                "new_domain_threshold_days": 30,
                "is_newly_registered": True,
                "is_expired": False,
                "missing_fields": [],
                "redacted_fields": ["contact_data"],
            }
        }
    ]
    result = reconcile_investigation_evidence(
        "https://fresh.example",
        evidence,
        model_prediction="legitimate"
    )
    assert result["verdict"] == "needs_review"
    assert result["confirmed_threat"] is False
    assert any("newly registered" in s.lower() for s in result["supporting_signals"])
    assert any("redacted" in x.lower() for x in result["limitations"])
    print("New domain supporting signal test passed.")


def test_rdap_outage_is_limitation_only():
    evidence = [
        {
            "tool": "domain_intelligence",
            "status": "success",
            "result": {"status": "rate_limited"}
        }
    ]
    result = reconcile_investigation_evidence(
        "https://example.com",
        evidence,
        model_prediction="legitimate"
    )
    assert result["verdict"] == "no_known_threat_detected"
    assert any("rate limited" in x.lower() for x in result["limitations"])
    print("RDAP outage limitation test passed.")


def test_conflicting_reputation_sources_explained():
    evidence = [
        {
            "tool": "reputation_enrichment",
            "status": "success",
            "result": {
                "status": "success",
                "sources": [
                    {
                        "source": "virustotal_domain_api",
                        "status": "success",
                        "verdict_signal": "flagged",
                        "summary": "2 malicious detections.",
                    },
                    {
                        "source": "google_safe_browsing_v4",
                        "status": "success",
                        "verdict_signal": "no_flags",
                        "summary": "No matches.",
                    },
                ],
            },
        }
    ]
    result = reconcile_investigation_evidence(
        "https://example.com",
        evidence,
        model_prediction="legitimate"
    )
    assert result["verdict"] == "needs_review"
    assert result["confirmed_threat"] is False
    assert any("conflicting" in r.lower() for r in result["reasons"])
    print("Conflicting reputation sources test passed.")


def test_budget_exhausted_prevents_low_risk_verdict():
    result = reconcile_investigation_evidence(
        "https://example.com",
        [],
        model_prediction="legitimate",
        budget_exhausted=True,
    )
    assert result["verdict"] == "inconclusive"
    assert result["risk_level"] == "unknown"
    print("Budget exhausted reconciliation test passed.")


if __name__ == "__main__":
    test_public_dns()
    test_private_dns()
    test_dns_failure()
    test_dns_without_records()
    test_new_domain_is_supporting_signal_only()
    test_rdap_outage_is_limitation_only()
    test_conflicting_reputation_sources_explained()
    test_budget_exhausted_prevents_low_risk_verdict()
    print("\nAll evidence reconciliation tests passed!")
