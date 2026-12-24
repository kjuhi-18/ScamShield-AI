from src.risk_engine.hybrid_decision import (
    build_hybrid_decision,
    prediction_from_hybrid_decision,
)


def test_verified_exact_threat_intel_is_authoritative():
    result = build_hybrid_decision(
        model_prediction="legitimate",
        intel={"confirmed_match": True, "exact_match": True},
        investigation=None,
    )
    assert result["verdict"] == "confirmed_malicious"
    assert result["risk_level"] == "high"
    assert prediction_from_hybrid_decision(result) == "malicious"


def test_phishing_model_cannot_be_downgraded_by_absence_of_ti():
    result = build_hybrid_decision(
        model_prediction="phishing",
        intel={"confirmed_match": False, "exact_match": False, "domain_match_count": 0},
        investigation=None,
    )
    assert result["verdict"] == "suspicious"
    assert result["risk_level"] == "moderate"


def test_unverified_exact_match_requires_review():
    result = build_hybrid_decision(
        model_prediction="legitimate",
        intel={"confirmed_match": False, "exact_match": True, "domain_match_count": 0},
        investigation=None,
    )
    assert result["verdict"] == "needs_review"
    assert result["risk_level"] == "moderate"


def test_incomplete_investigation_is_not_low_risk():
    result = build_hybrid_decision(
        model_prediction="legitimate",
        intel={"confirmed_match": False, "exact_match": False, "domain_match_count": 0},
        investigation={
            "investigation_status": "budget_exhausted",
            "assessment": {"limitations": [], "supporting_signals": [], "reasons": []},
            "evidence": [],
        },
    )
    assert result["verdict"] == "inconclusive"
    assert result["risk_level"] == "unknown"


def test_complete_no_signal_case_is_no_known_threat_not_safe():
    result = build_hybrid_decision(
        model_prediction="legitimate",
        intel={"confirmed_match": False, "exact_match": False, "domain_match_count": 0},
        investigation=None,
    )
    assert result["verdict"] == "no_known_threat_detected"
    assert "not a guarantee" in result["safety_note"]



def test_gemini_cannot_downgrade_model_signal(monkeypatch):
    import src.risk_engine.hybrid_decision as layer

    monkeypatch.setattr(
        layer,
        "_gemini_review",
        lambda payload: {
            "verdict": "no_known_threat_detected",
            "rationale": "Model suggested no threat.",
        },
    )
    result = layer.build_hybrid_decision(
        model_prediction="phishing",
        intel={"confirmed_match": False, "exact_match": False, "domain_match_count": 0},
        investigation=None,
    )
    assert result["verdict"] == "suspicious"
    assert result["risk_level"] == "moderate"
    assert result["llm_review"]["applied"] is False


def test_confirmed_phishing_indicator_keeps_phishing_label():
    result = build_hybrid_decision(
        model_prediction="legitimate",
        intel={"confirmed_match": True, "exact_match": True},
        investigation=None,
    )
    assert prediction_from_hybrid_decision(result, threat_type="phishing") == "phishing"
