import time
from unittest.mock import patch

from src.risk_engine.dns_investigator import investigate_dns
from src.risk_engine.investigation_orchestrator import investigate_url
from src.risk_engine.investigation_planner import (
    InvestigationBudget,
    choose_next_action,
    summarize_evidence_and_gaps,
)
from src.risk_engine.tls_investigator import investigate_tls


def test_concurrent_dns_does_not_double_latency():
    def slow_resolve(domain, record_type, timeout, lifetime):
        time.sleep(0.5)
        if record_type == "A":
            return ([{"address": "93.184.216.34", "version": 4, "is_global": True}], [], False)
        return ([{"address": "2606:2800:220:1:248:1893:25c8:1946", "version": 6, "is_global": True}], [], False)

    with patch("src.risk_engine.dns_investigator._resolve_single_record_type", side_effect=slow_resolve):
        t0 = time.monotonic()
        res = investigate_dns("https://example.com", timeout=1.0, lifetime=1.5)
        elapsed = time.monotonic() - t0

    assert res["status"] == "success"
    assert res["public_ip_count"] == 2
    assert res["external_requests_made"] == 2
    # Sequential would be >= 1.0s; concurrent finishes in ~0.5s.
    assert elapsed < 0.85, f"Expected concurrent DNS < 0.85s, got {elapsed:.2f}s"
    print(f"Concurrent DNS test passed (elapsed={elapsed:.2f}s).")


def test_tls_reuses_validated_dns_and_blocks_non_public():
    # Non-public IP passed via resolved_ips MUST still be blocked without DNS call.
    with patch("src.risk_engine.tls_investigator.investigate_dns") as mock_dns:
        blocked = investigate_tls(
            "https://example.com",
            resolved_ips=[{"address": "10.0.0.5", "is_global": False}],
        )
        assert mock_dns.call_count == 0
    assert blocked["status"] == "blocked"
    assert blocked["external_requests_made"] == 0

    # Mixed public + private MUST still be blocked.
    with patch("src.risk_engine.tls_investigator.investigate_dns") as mock_dns:
        blocked2 = investigate_tls(
            "https://example.com",
            resolved_ips=[
                {"address": "93.184.216.34", "is_global": True},
                {"address": "192.168.1.1", "is_global": False},
            ],
        )
        assert mock_dns.call_count == 0
    assert blocked2["status"] == "blocked"
    print("TLS DNS-reuse and non-public blocking test passed.")


def test_tls_timeout_handled_cleanly():
    with patch(
        "src.risk_engine.tls_investigator.socket.create_connection",
        side_effect=TimeoutError("handshake timed out"),
    ):
        res = investigate_tls(
            "https://example.com",
            resolved_ips=[{"address": "93.184.216.34", "is_global": True}],
            timeout=0.5,
        )
    assert res["status"] == "failed"
    assert "timed out" in res["message"].lower()
    print("TLS timeout handling test passed.")


@patch("src.risk_engine.investigation_orchestrator.predict_url")
@patch("src.risk_engine.investigation_orchestrator.run_investigation_tool")
def test_limited_remaining_time_skips_rdap_and_stays_inconclusive(mock_tool, mock_model):
    def slow_early_tools(tool_name, arguments, db=None):
        if tool_name == "dns_investigator":
            time.sleep(0.9)
            return {
                "tool": "dns_investigator",
                "status": "success",
                "dns_resolved": True,
                "public_ip_count": 1,
                "non_public_ip_count": 0,
                "ip_addresses": [{"address": "93.184.216.34", "is_global": True}],
            }
        if tool_name == "tls_investigator":
            time.sleep(0.9)
            return {
                "tool": "tls_investigator",
                "status": "success",
                "certificate_valid": True,
                "hostname_verified": True,
                "chain_verified": True,
            }
        if tool_name == "domain_intelligence":
            raise AssertionError("RDAP should NOT have been started with insufficient time!")
        if tool_name == "url_structure_inspector":
            return {
                "tool": "url_structure_inspector",
                "status": "success",
                "uses_https": True,
                "contains_credentials": False,
                "is_ip_address": False,
            }
        return {
            "tool": "threat_intelligence_lookup",
            "status": "success",
            "confirmed_match": False,
            "exact_match": False,
            "domain_match_count": 0,
        }

    mock_tool.side_effect = slow_early_tools
    mock_model.return_value = {
        "url": "https://example.com",
        "prediction": "legitimate",
        "phishing_probability": 0.01,
        "threshold": 0.176,
    }

    # Budget leaves < 2.0s after DNS(0.9s) + TLS(0.9s) + cleanup margin(0.75s).
    budget = InvestigationBudget(
        max_iterations=7,
        max_wall_clock_seconds=4.0,
        per_tool_timeout_seconds=2.5,
    )
    res = investigate_url(db=object(), url="https://example.com", budget=budget)

    assert res["investigation_status"] == "budget_exhausted"
    assert res["stop_reason"] == "time_budget_exhausted"
    assert res["assessment"]["verdict"] == "inconclusive"
    assert any(
        step.get("execution_status") == "skipped_budget"
        and step.get("selected_tool") == "domain_intelligence"
        for step in res["decision_trace"]
    )
    print("Limited remaining time skips RDAP test passed.")


def test_planner_skips_llm_below_6s_budget():
    executed = {"url_structure_inspector", "threat_intelligence_lookup"}
    summary = summarize_evidence_and_gaps(
        [{"tool": "url_structure_inspector", "status": "success", "result": {"uses_https": True}}],
        executed,
    )
    with patch.dict("os.environ", {"GEMINI_API_KEY": "fake-key"}, clear=False), \
         patch("src.risk_engine.investigation_planner._call_llm_planner") as mock_llm:
        decision, mode = choose_next_action(
            summary,
            executed,
            deadline=time.monotonic() + 4.5,  # < 6.0s threshold
            planner_timeout_seconds=1.0,
        )
        assert mock_llm.call_count == 0
    assert mode == "deterministic_fallback"
    assert decision.tool_name == "dns_investigator"
    print("Planner skips LLM below 6s budget test passed.")


if __name__ == "__main__":
    test_concurrent_dns_does_not_double_latency()
    test_tls_reuses_validated_dns_and_blocks_non_public()
    test_tls_timeout_handled_cleanly()
    test_limited_remaining_time_skips_rdap_and_stays_inconclusive()
    test_planner_skips_llm_below_6s_budget()
    print("\nAll performance guard tests passed!")
