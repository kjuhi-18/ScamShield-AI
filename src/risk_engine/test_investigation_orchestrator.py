from unittest.mock import patch

from src.risk_engine.investigation_orchestrator import investigate_url
from src.risk_engine.investigation_planner import InvestigationBudget


def _fake_tool_runner(tool_name, arguments, db=None):
    url = arguments["url"]
    if tool_name == "url_structure_inspector":
        return {
            "tool": "url_structure_inspector",
            "status": "success",
            "uses_https": True,
            "contains_credentials": False,
            "is_ip_address": False,
            "is_public_ip": None,
        }
    if tool_name == "threat_intelligence_lookup":
        return {
            "tool": "threat_intelligence_lookup",
            "status": "success",
            "confirmed_match": False,
            "exact_match": False,
            "domain_match_count": 0,
        }
    if tool_name == "dns_investigator":
        return {
            "tool": "dns_investigator",
            "status": "success",
            "dns_resolved": True,
            "public_ip_count": 1,
            "non_public_ip_count": 0,
            "ip_addresses": [{"address": "93.184.216.34", "is_global": True}],
        }
    if tool_name == "tls_investigator":
        return {
            "tool": "tls_investigator",
            "status": "success",
            "certificate_valid": True,
            "hostname_verified": True,
            "chain_verified": True,
        }
    if tool_name == "domain_intelligence":
        return {
            "tool": "domain_intelligence",
            "status": "success",
            "age_days": 5000,
            "is_newly_registered": False,
            "is_expired": False,
            "missing_fields": [],
            "redacted_fields": [],
        }
    if tool_name == "reputation_enrichment":
        return {
            "tool": "reputation_enrichment",
            "status": "deferred",
            "sources": [],
            "message": "Deferred (no external API keys configured).",
        }
    raise ValueError(f"Unexpected tool: {tool_name} for {url}")


@patch("src.risk_engine.investigation_orchestrator.predict_url")
@patch("src.risk_engine.investigation_orchestrator.run_investigation_tool")
def test_successful_autonomous_investigation(mock_tool, mock_model):
    mock_tool.side_effect = _fake_tool_runner
    mock_model.return_value = {
        "url": "https://example.com",
        "prediction": "legitimate",
        "phishing_probability": 0.02,
        "threshold": 0.176,
    }

    result = investigate_url(db=object(), url="https://example.com")

    assert result["investigation_status"] == "completed"
    assert result["stop_reason"] == "all_relevant_checks_completed"
    assert result["assessment"]["verdict"] == "no_known_threat_detected"
    assert result["model_analysis"]["prediction"] == "legitimate"
    assert result["execution_summary"]["successful_tool_count"] == 6
    assert len(result["decision_trace"]) >= 6
    assert "duration_ms" in result
    assert "budget_summary" in result
    print("Successful autonomous investigation test passed.")


@patch("src.risk_engine.investigation_orchestrator.predict_url")
@patch("src.risk_engine.investigation_orchestrator.run_investigation_tool")
def test_confirmed_threat_early_stop(mock_tool, mock_model):
    def confirmed_runner(tool_name, arguments, db=None):
        if tool_name == "threat_intelligence_lookup":
            return {
                "tool": "threat_intelligence_lookup",
                "status": "success",
                "confirmed_match": True,
                "exact_match": True,
                "domain_match_count": 1,
            }
        return _fake_tool_runner(tool_name, arguments, db=db)

    mock_tool.side_effect = confirmed_runner
    mock_model.return_value = {
        "url": "https://example.com",
        "prediction": "legitimate",
        "phishing_probability": 0.02,
        "threshold": 0.176,
    }

    result = investigate_url(db=object(), url="https://example.com")

    assert result["investigation_status"] == "stopped_early"
    assert result["stop_reason"] == "confirmed_threat_early_stop"
    assert result["assessment"]["verdict"] == "confirmed_malicious"
    assert result["assessment"]["confirmed_threat"] is True
    assert result["execution_summary"]["external_requests_used"] == 0
    print("Confirmed threat early stop test passed.")


@patch("src.risk_engine.investigation_orchestrator.predict_url")
@patch("src.risk_engine.investigation_orchestrator.run_investigation_tool")
def test_budget_exhaustion_reports_inconclusive(mock_tool, mock_model):
    mock_tool.side_effect = _fake_tool_runner
    mock_model.return_value = {
        "url": "https://example.com",
        "prediction": "legitimate",
        "phishing_probability": 0.02,
        "threshold": 0.176,
    }

    tight_budget = InvestigationBudget(max_iterations=2)
    result = investigate_url(
        db=object(),
        url="https://example.com",
        budget=tight_budget,
    )

    assert result["investigation_status"] == "budget_exhausted"
    assert result["stop_reason"] == "max_iterations_reached"
    assert result["assessment"]["verdict"] == "inconclusive"
    assert result["assessment"]["risk_level"] == "unknown"
    print("Budget exhaustion test passed.")


@patch("src.risk_engine.investigation_orchestrator.predict_url")
@patch("src.risk_engine.investigation_orchestrator.run_investigation_tool")
def test_model_failure(mock_tool, mock_model):
    mock_tool.side_effect = _fake_tool_runner
    mock_model.side_effect = RuntimeError("Simulated model failure")

    result = investigate_url(db=object(), url="https://example.com")

    assert result["investigation_status"] == "completed"
    assert result["model_analysis"] is None
    assert result["execution_summary"]["total_evidence_count"] == 7
    print("Model failure handling test passed.")


def test_invalid_url():
    try:
        investigate_url(db=object(), url="")
        assert False, "Empty URL should be rejected."
    except ValueError:
        pass
    print("Invalid URL test passed.")


@patch("src.risk_engine.investigation_orchestrator.predict_url")
@patch("src.risk_engine.investigation_orchestrator.run_investigation_tool")
def test_non_blocking_timeout_does_not_wait_for_hung_worker(mock_tool, mock_model):
    import time

    worker_exit_time = {"value": None}

    def slow_domain_runner(tool_name, arguments, db=None):
        if tool_name == "domain_intelligence":
            time.sleep(2.5)
            worker_exit_time["value"] = time.monotonic()
        return _fake_tool_runner(tool_name, arguments, db=db)

    mock_tool.side_effect = slow_domain_runner
    mock_model.return_value = {
        "url": "https://example.com",
        "prediction": "legitimate",
        "phishing_probability": 0.02,
        "threshold": 0.176,
    }

    budget = InvestigationBudget(
        max_iterations=7,
        per_tool_timeout_seconds=0.3,
        max_wall_clock_seconds=8.0,
    )
    result = investigate_url(db=object(), url="https://example.com", budget=budget)
    returned_at = time.monotonic()

    # Orchestrator MUST return before the 2.5s hung worker finishes.
    assert worker_exit_time["value"] is None or returned_at < worker_exit_time["value"], (
        "Orchestrator blocked waiting for timed-out worker thread!"
    )
    domain_entry = next(
        e for e in result["evidence"] if e.get("tool") == "domain_intelligence"
    )
    assert domain_entry["status"] == "failed"
    assert "timed out" in domain_entry["error"].lower()
    print(f"Non-blocking timeout test passed (duration_ms={result['duration_ms']}).")


@patch("src.risk_engine.investigation_orchestrator.predict_url")
@patch("src.risk_engine.investigation_orchestrator.run_investigation_tool")
def test_accurate_external_request_accounting(mock_tool, mock_model):
    def accounted_runner(tool_name, arguments, db=None):
        base = _fake_tool_runner(tool_name, arguments, db=db)
        if tool_name == "domain_intelligence":
            base["external_requests_made"] = 2  # bootstrap + domain query
        elif tool_name == "reputation_enrichment":
            base["external_requests_made"] = 0  # deferred
        return base

    mock_tool.side_effect = accounted_runner
    mock_model.return_value = {
        "url": "https://example.com",
        "prediction": "legitimate",
        "phishing_probability": 0.02,
        "threshold": 0.176,
    }

    result = investigate_url(db=object(), url="https://example.com")
    # dns(2) + tls(1) + domain(2) + reputation(0) = 5
    assert result["execution_summary"]["external_requests_used"] == 5
    assert result["budget_summary"]["external_requests_used"] == 5
    print("Accurate external request accounting test passed.")


if __name__ == "__main__":
    test_successful_autonomous_investigation()
    test_confirmed_threat_early_stop()
    test_budget_exhaustion_reports_inconclusive()
    test_model_failure()
    test_invalid_url()
    test_non_blocking_timeout_does_not_wait_for_hung_worker()
    test_accurate_external_request_accounting()
    print("\nAll investigation orchestrator tests passed!")
