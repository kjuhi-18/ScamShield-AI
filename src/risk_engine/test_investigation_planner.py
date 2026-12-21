import os
from unittest.mock import patch

from pydantic import ValidationError

from src.risk_engine.investigation_planner import (
    choose_next_action,
    create_investigation_plan,
    execute_investigation_plan,
    summarize_evidence_and_gaps,
)
from src.risk_engine.investigation_schemas import InvestigationDecision


def test_plan_creation():
    plan = create_investigation_plan("https://www.google.com")
    assert plan["status"] == "plan_created"
    assert plan["planned_tool_count"] == 6

    names = [item["tool"] for item in plan["plan"]]
    assert "url_structure_inspector" in names
    assert "threat_intelligence_lookup" in names
    assert "dns_investigator" in names
    assert "tls_investigator" in names
    assert "domain_intelligence" in names
    assert "reputation_enrichment" in names
    print("Plan creation passed:", names)


def test_plan_rejects_unregistered_tool():
    invalid_plan = {
        "url": "https://www.google.com",
        "plan": [
            {
                "tool": "arbitrary_python_execution",
                "reason": "Invalid tool"
            }
        ]
    }

    try:
        execute_investigation_plan(
            db=None,
            url="https://www.google.com",
            plan=invalid_plan
        )
    except ValueError:
        print("Unregistered planned tool correctly rejected.")
    else:
        raise AssertionError("Invalid tool was accepted.")


def test_plan_url_mismatch():
    plan = create_investigation_plan("https://www.google.com")

    try:
        execute_investigation_plan(
            db=None,
            url="https://example.com",
            plan=plan
        )
    except ValueError:
        print("Plan URL mismatch correctly rejected.")
    else:
        raise AssertionError("Mismatched URL was accepted.")


def test_decision_schema_validation():
    d1 = InvestigationDecision(
        action="run_tool",
        tool_name="dns_investigator",
        reason="Need DNS resolution.",
    )
    assert d1.action == "run_tool"
    assert d1.tool_name == "dns_investigator"

    d2 = InvestigationDecision(
        action="finish",
        tool_name=None,
        reason="All checks completed.",
    )
    assert d2.action == "finish"

    for bad_kwargs in (
        {"action": "run_tool", "tool_name": None, "reason": "Missing tool"},
        {"action": "finish", "tool_name": "dns_investigator", "reason": "Bad finish"},
    ):
        try:
            InvestigationDecision(**bad_kwargs)
            raise AssertionError(f"Expected ValidationError for {bad_kwargs}")
        except ValidationError:
            pass

    print("Decision schema validation passed.")


def test_deterministic_fallback_and_early_stop():
    evidence = [
        {
            "tool": "url_structure_inspector",
            "status": "success",
            "result": {"uses_https": True, "is_ip_address": False, "contains_credentials": False},
        },
        {
            "tool": "threat_intelligence_lookup",
            "status": "success",
            "result": {"confirmed_match": True},
        },
    ]
    summary = summarize_evidence_and_gaps(
        evidence,
        {"url_structure_inspector", "threat_intelligence_lookup"},
    )
    decision, mode = choose_next_action(
        summary,
        {"url_structure_inspector", "threat_intelligence_lookup"},
    )
    assert decision.action == "finish"
    assert decision.tool_name is None
    assert mode == "deterministic"

    # Without confirmed threat and without GEMINI_API_KEY, uses deterministic fallback.
    evidence[1]["result"] = {"confirmed_match": False}
    summary2 = summarize_evidence_and_gaps(
        evidence,
        {"url_structure_inspector", "threat_intelligence_lookup"},
    )
    with patch.dict(os.environ, {"GEMINI_API_KEY": ""}, clear=False):
        decision2, mode2 = choose_next_action(
            summary2,
            {"url_structure_inspector", "threat_intelligence_lookup"},
        )
    assert decision2.action == "run_tool"
    assert decision2.tool_name == "dns_investigator"
    assert mode2 == "deterministic_fallback"
    print("Deterministic fallback and early stop test passed.")


def test_slow_llm_planner_falls_back_to_domain_intelligence():
    import time

    evidence = [
        {
            "tool": "url_structure_inspector",
            "status": "success",
            "result": {"uses_https": True, "is_ip_address": False, "contains_credentials": False},
        },
        {
            "tool": "threat_intelligence_lookup",
            "status": "success",
            "result": {"confirmed_match": False},
        },
        {
            "tool": "dns_investigator",
            "status": "success",
            "result": {"dns_resolved": True, "public_ip_count": 1, "non_public_ip_count": 0},
        },
        {
            "tool": "tls_investigator",
            "status": "success",
            "result": {"status": "success", "certificate_valid": True},
        },
    ]
    executed = {
        "url_structure_inspector",
        "threat_intelligence_lookup",
        "dns_investigator",
        "tls_investigator",
    }
    summary = summarize_evidence_and_gaps(evidence, executed)

    def slow_llm(*args, **kwargs):
        time.sleep(2.5)
        return InvestigationDecision(
            action="finish",
            tool_name=None,
            reason="Too late",
        )

    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}, clear=False), \
         patch("src.risk_engine.investigation_planner._call_llm_planner", side_effect=slow_llm):
        t0 = time.monotonic()
        decision, mode = choose_next_action(
            summary,
            executed,
            deadline=time.monotonic() + 10.0,
            planner_timeout_seconds=0.3,
        )
        elapsed = time.monotonic() - t0

    assert elapsed < 1.2, f"LLM planner fallback took too long: {elapsed:.2f}s"
    assert mode == "deterministic_fallback"
    assert decision.action == "run_tool"
    assert decision.tool_name == "domain_intelligence"
    print(f"Slow LLM planner fallback test passed (elapsed={elapsed:.2f}s).")


def test_low_remaining_budget_skips_llm_call():
    import time

    executed = {
        "url_structure_inspector",
        "threat_intelligence_lookup",
        "dns_investigator",
        "tls_investigator",
    }
    summary = summarize_evidence_and_gaps(
        [{"tool": "url_structure_inspector", "status": "success", "result": {"uses_https": True}}],
        executed,
    )

    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}, clear=False), \
         patch("src.risk_engine.investigation_planner._call_llm_planner") as mock_llm:
        decision, mode = choose_next_action(
            summary,
            executed,
            deadline=time.monotonic() + 1.5,  # < MIN_BUDGET_FOR_LLM_SECONDS (3.0s)
            planner_timeout_seconds=2.0,
        )
        assert mock_llm.call_count == 0
    assert mode == "deterministic_fallback"
    assert decision.action == "run_tool"
    assert decision.tool_name == "domain_intelligence"
    print("Low remaining budget skips LLM call test passed.")


if __name__ == "__main__":
    test_plan_creation()
    test_plan_rejects_unregistered_tool()
    test_plan_url_mismatch()
    test_decision_schema_validation()
    test_deterministic_fallback_and_early_stop()
    test_slow_llm_planner_falls_back_to_domain_intelligence()
    test_low_remaining_budget_skips_llm_call()
    print("\nAll investigation planner tests passed!")
