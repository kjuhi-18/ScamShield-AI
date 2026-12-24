
from sqlalchemy.orm import Session

from src.text_detection.predict import predict_spam
from src.url_detection.predict import predict_url
from src.url_detection.url_extractor import extract_urls
from src.url_detection.threat_intel import check_url_threat_intel
from src.risk_engine.investigation_orchestrator import investigate_url
from src.risk_engine.hybrid_decision import (
    build_hybrid_decision,
    prediction_from_hybrid_decision,
)


def _should_investigate(result: dict) -> bool:
    """Use existing model/TI outputs to decide whether to collect deeper evidence."""
    if str(result.get("prediction", "")).lower() in {
        "phishing", "malicious", "suspicious", "inconclusive"
    }:
        return True
    return bool(
        result.get("exact_match")
        or result.get("confirmed_match")
        or int(result.get("domain_match_count") or 0) > 0
    )


def analyse_single_url(db: Session, url: str) -> dict:
    """
    Analyse one URL using the existing Random Forest
    and PostgreSQL threat-intelligence database.
    """

    # Existing Random Forest inference. No model changes.
    model_result = predict_url(url)

    # Existing PostgreSQL threat-intelligence lookup.
    intel = check_url_threat_intel(db, url)

    prediction = model_result["prediction"]
    threat_type = None

    # Only a verified exact match can override the RF verdict.
    if intel["confirmed_match"]:
        verified_matches = [
            item for item in intel["exact_sources"]
            if item["verified"]
        ]

        threat_types = {
            item["threat_type"]
            for item in verified_matches
        }

        if "phishing" in threat_types:
            prediction = "phishing"
            threat_type = "phishing"

        elif threat_types:
            prediction = "malicious"
            threat_type = next(iter(threat_types))

    elif intel["exact_match"]:
        # An unverified exact match is supporting evidence only.
        prediction = (
            "suspicious"
            if prediction == "legitimate"
            else prediction
        )

    elif intel["domain_match_count"] > 0:
        # Domain-level indicators are not exact URL confirmation.
        if prediction == "legitimate":
            prediction = "suspicious"

    if threat_type is None and intel["exact_sources"]:
        threat_type = next(
            (
                item["threat_type"]
                for item in intel["exact_sources"]
                if item.get("threat_type")
            ),
            None
        )

    result = {
        "url": url,
        "prediction": prediction,
        "model_prediction": model_result["prediction"],
        "phishing_probability": model_result["phishing_probability"],
        "threshold": model_result["threshold"],
        "threat_intel_verdict": intel["verdict"],
        "threat_intel_status": intel["status"],
        "threat_type": threat_type,
        "threat_intel_sources": (
            intel["exact_sources"]
            if intel["exact_match"]
            else intel["domain_sources"]
        ),
        "exact_match": intel["exact_match"],
        "confirmed_match": intel["confirmed_match"],
        "domain_match_count": intel["domain_match_count"],
        "investigation_triggered": False,
        "investigation": None,
    }

    # Automatically investigate flagged links. The investigation's own
    # bounded planner, tool allowlist and time/request budgets remain in force.
    if _should_investigate(result):
        result["investigation_triggered"] = True
        try:
            investigation = investigate_url(db=db, url=url)
            result["investigation"] = investigation
            assessment = investigation.get("assessment") or {}
            if assessment.get("confirmed_threat"):
                result["prediction"] = (
                    "phishing"
                    if result.get("threat_type") == "phishing"
                    else "malicious"
                )
            result["investigation_verdict"] = assessment.get("verdict")
            result["investigation_risk_level"] = assessment.get("risk_level")
        except Exception:
            # Preserve the existing URL result if deeper checks fail.
            result["investigation_error"] = "Additional investigation was unavailable."

    # Apply the same final decision policy used by the standalone URL endpoint.
    hybrid_decision = build_hybrid_decision(
        model_prediction=model_result.get("prediction"),
        intel=intel,
        investigation=result.get("investigation"),
    )
    result["hybrid_decision"] = hybrid_decision
    result["prediction"] = prediction_from_hybrid_decision(
        hybrid_decision,
        threat_type=result.get("threat_type"),
    )
    return result


def determine_overall_risk(text_result: dict, url_results: list) -> dict:
    """
    Determine overall risk using transparent evidence rules.

    This is a categorical policy, not a probability.
    """

    reasons = []
    recommendations = []

    # Verified exact malicious URL match.
    confirmed_urls = [
        item for item in url_results
        if item["confirmed_match"]
    ]

    if confirmed_urls:
        threat_types = {
            item["threat_type"] for item in confirmed_urls
        }

        if "phishing" in threat_types:
            reasons.append(
                "At least one URL has a verified exact phishing "
                "indicator in threat intelligence."
            )

        if threat_types - {"phishing"}:
            reasons.append(
                "At least one URL has a verified exact malware "
                "or other malicious threat indicator."
            )

        recommendations.append(
            "Do not open the flagged links or enter credentials."
        )
        recommendations.append(
            "Verify the message through the organisation's official "
            "website, app, or contact number."
        )

        return {
            "overall_risk": "high",
            "overall_verdict": "confirmed_threat",
            "risk_reasons": reasons,
            "recommendations": recommendations
        }

    # Model or supporting evidence without a verified exact match.
    suspicious_urls = [
        item for item in url_results
        if item["prediction"] in ("phishing", "malicious", "suspicious")
    ]

    if suspicious_urls:
        reasons.append(
            f"{len(suspicious_urls)} URL(s) were classified as "
            "phishing, malicious, or suspicious by the URL analysis."
        )

    if text_result["prediction"] == "spam":
        reasons.append(
            "The SMS model classified the message as spam."
        )

    if suspicious_urls or text_result["prediction"] == "spam":
        recommendations.append(
            "Avoid clicking links or replying with sensitive information."
        )
        recommendations.append(
            "Verify unexpected requests through an independent official channel."
        )

        return {
            "overall_risk": "moderate",
            "overall_verdict": "suspicious_message",
            "risk_reasons": reasons,
            "recommendations": recommendations
        }

    # No positive threat signals.
    if url_results:
        reasons.append(
            "No URL was classified as a confirmed or model-detected threat."
        )
    else:
        reasons.append(
            "No URLs were found in the submitted message."
        )

    if text_result["prediction"] == "ham":
        reasons.append(
            "The SMS model classified the message as ham."
        )

        return {
            "overall_risk": "low",
            "overall_verdict": "no_threat_detected",
            "risk_reasons": reasons,
            "recommendations": [
                "Remain cautious with unexpected requests.",
                "Never share passwords, PINs, or OTPs."
            ]
        }

    return {
        "overall_risk": "inconclusive",
        "overall_verdict": "unable_to_determine",
        "risk_reasons": [
            "Available evidence was insufficient for a confident assessment."
        ],
        "recommendations": [
            "Verify the message independently before taking action."
        ]
    }


def scan_combined_message(
    db: Session,
    message: str,
    model: str = "distilbert"
) -> dict:
    """
    Scan a complete SMS, email, or message.

    Analyses message text and every extracted URL.
    """

    if not message or not message.strip():
        raise ValueError("Message cannot be empty.")

    # 1. Analyse the complete message.
    text_result = predict_spam(message, model)

    # 2. Extract and normalize URLs.
    urls = extract_urls(message)

    # 3. Analyse every extracted URL.
    url_results = []

    for url in urls:
        try:
            result = analyse_single_url(db, url)
            url_results.append(result)

        except ValueError:
            # Keep an individual URL error visible.
            url_results.append({
                "url": url,
                "prediction": "inconclusive",
                "model_prediction": "not_available",
                "phishing_probability": None,
                "threshold": None,
                "threat_intel_verdict": "not_checked",
                "threat_intel_status": "analysis_failed",
                "threat_type": None,
                "threat_intel_sources": [],
                "exact_match": False,
                "confirmed_match": False,
                "domain_match_count": 0,
                "error": "This URL could not be analysed."
            })

    # 4. Determine overall risk.
    overall = determine_overall_risk(
        text_result,
        url_results
    )

    return {
        "message": message,
        "overall_risk": overall["overall_risk"],
        "overall_verdict": overall["overall_verdict"],
        "text_analysis": text_result,
        "extracted_url_count": len(urls),
        "url_results": url_results,
        "risk_reasons": overall["risk_reasons"],
        "recommendations": overall["recommendations"],
        "limitations": [
            "Automated assessment; not a guarantee of safety.",
            "URLs are analysed without visiting or downloading their content.",
            "A URL absent from threat-intelligence feeds is not necessarily safe.",
            "The overall risk is a rule-based category, not a calibrated probability."
        ]
    }
