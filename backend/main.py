
import logging
import json

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from src.text_detection.predict import predict_spam
from src.text_detection.schemas import (
    TextPredictionRequest,
    TextPredictionResponse
)
from src.text_detection.combined_schemas import (
    CombinedScanRequest,
    CombinedScanResponse
)
from src.risk_engine.combined_scanner import scan_combined_message
from src.url_detection.threat_intel import check_url_threat_intel
from backend.history import router as history_router
from backend.config import settings
from src.url_detection.predict import predict_url
from src.url_detection.schemas import URLRequest, URLResponse
from fastapi import Depends
from sqlalchemy.orm import Session
from src.risk_engine.investigation_schemas import (
    URLInvestigationRequest
)

from src.risk_engine.investigation_orchestrator import (
    investigate_url
)
from src.risk_engine.hybrid_decision import (
    build_hybrid_decision,
    prediction_from_hybrid_decision,
)
from backend.database import get_db
from backend.models import ScanHistory, User
from backend.auth import get_current_user
from backend.auth_routes import router as auth_router, admin_router
from backend.reports import router as reports_router

# Logging configuration
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("scamshield")


def should_trigger_url_investigation(
    prediction: str,
    intel: dict,
    phishing_probability: float | None = None,
    threshold: float | None = None,
) -> bool:
    """Trigger deeper investigation only when initial checks raise a signal."""
    flagged_predictions = {"phishing", "malicious", "suspicious", "inconclusive"}
    if str(prediction).lower() in flagged_predictions:
        return True
    if intel.get("exact_match") or intel.get("confirmed_match"):
        return True
    if int(intel.get("domain_match_count") or 0) > 0:
        return True
    # Preserve the model's existing threshold; this only decides whether
    # additional evidence collection is warranted.
    if (
        phishing_probability is not None
        and threshold is not None
        and float(phishing_probability) >= float(threshold)
    ):
        return True
    return False

limiter = Limiter(key_func=get_remote_address)
app = FastAPI(
    title=settings.app_name,
    description="AI-powered SMS spam and URL phishing detection API",
    version=settings.app_version
)
app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.middleware("http")
async def limit_request_size(request: Request, call_next):

    max_size = settings.max_request_size

    content_length = request.headers.get("content-length")

    if content_length:
        try:
            if int(content_length) > max_size:
                return JSONResponse(
                    status_code=413,
                    content={
                        "success": False,
                        "error": "Request Too Large",
                        "message": "Request body cannot exceed 32 KB."
                    }
                )
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "error": "Invalid Content-Length"
                }
            )

    body = await request.body()

    if len(body) > max_size:
        return JSONResponse(
            status_code=413,
            content={
                "success": False,
                "error": "Request Too Large",
                "message": "Request body cannot exceed 32 KB."
            }
        )

    return await call_next(request)

# Request validation errors
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError
):
    return JSONResponse(
        status_code=422,
        content={
            "success": False,
            "error": "Validation Error",
            "details": [
                {
                    "field": ".".join(str(part) for part in error["loc"]),
                    "message": error["msg"]
                }
                for error in exc.errors()
            ]
        }
    )


# General application exception handler
@app.exception_handler(Exception)
async def general_exception_handler(
    request: Request,
    exc: Exception
):
    logger.exception(
        "Unhandled application error on %s",
        request.url.path
    )

    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": "Internal Server Error",
            "message": "Something went wrong while processing your request."
        }
    )


@app.get("/")
def home():
    return {
        "message": "Welcome to ScamShield AI API",
        "status": "running"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "ScamShield AI"
    }

@app.post(
    "/predict/text",
    response_model=TextPredictionResponse
)
@limiter.limit(settings.rate_limit)
def predict_text(
    request: Request,
    body: TextPredictionRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        result = predict_spam(
            body.message,
            body.model
        )

        response = TextPredictionResponse(**result)

        # Select the available model score.
        score = response.spam_probability
        score_type = "spam_probability"

        if score is None:
            score = response.decision_score
            score_type = "decision_score"

        save_scan(
            db=db,
            user_id=user.id,
            scan_type="SMS",
            input_text=body.message,
            prediction=response.prediction,
            model=response.model,
            score=score,
            score_type=score_type if score is not None else None,
            report_data=response.model_dump()
        )

        return response

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        logger.exception("SMS prediction failed")

        raise HTTPException(
            status_code=500,
            detail="SMS prediction failed. Please try again later."
        )


@app.post(
    "/predict/url",
    response_model=URLResponse
)
@limiter.limit(settings.rate_limit)
def predict_url_endpoint(
    request: Request,
    body: URLRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        # 1. Run the existing Random Forest model unchanged.
        result = predict_url(body.url)

        # 2. Check PostgreSQL threat intelligence.
        intel = check_url_threat_intel(db, body.url)

        # 3. Preserve the original ML prediction.
        model_prediction = result["prediction"]

        # 4. Apply only verified exact-match overrides.
        final_prediction = model_prediction
        matched_threat_type = None

        if intel["confirmed_match"]:
            matched_threat_type = next(
                (
                    item["threat_type"]
                    for item in intel["exact_sources"]
                    if item["verified"]
                ),
                None
            )

            if matched_threat_type == "phishing":
                final_prediction = "phishing"

            else:
                # URLhaus malware indicators are not phishing labels.
                final_prediction = "malicious"

        # Domain-only matches and unverified exact matches
        # remain additional evidence, not automatic verdicts.
        response_data = {
            **result,
            "prediction": final_prediction,
            "threat_intel_verdict": intel["verdict"],
            "threat_intel_status": intel["status"],
            "threat_type": matched_threat_type,
            "threat_intel_sources": (
                intel["exact_sources"]
                if intel["exact_match"]
                else intel["domain_sources"]
            ),
            "exact_match": intel["exact_match"],
            "confirmed_match": intel["confirmed_match"],
            "domain_match_count": intel["domain_match_count"]
        }

        # 5. Automatically run the bounded agentic investigation when the
        # initial URL model or threat-intelligence checks raise a signal.
        investigation_result = None
        investigation_triggered = should_trigger_url_investigation(
            prediction=final_prediction,
            intel=intel,
            phishing_probability=result.get("phishing_probability"),
            threshold=result.get("threshold"),
        )

        if investigation_triggered:
            try:
                investigation_result = investigate_url(
                    db=db,
                    url=body.url,
                )
                assessment = investigation_result.get("assessment") or {}
                # Only a verified threat assessment may strengthen the
                # categorical verdict; other findings remain supporting evidence.
                if assessment.get("confirmed_threat"):
                    final_prediction = (
                        "phishing"
                        if matched_threat_type == "phishing"
                        else "malicious"
                    )
                response_data["prediction"] = final_prediction
            except Exception:
                # A failed enrichment must not discard the base ML/TI result.
                logger.exception("Automatic URL investigation failed")

        # 6. Final hybrid decision: deterministic evidence hierarchy first,
        # optional Gemini review for ambiguous cases. Gemini cannot downgrade
        # a positive signal or override verified threat intelligence.
        hybrid_decision = build_hybrid_decision(
            model_prediction=model_prediction,
            intel=intel,
            investigation=investigation_result,
        )
        final_prediction = prediction_from_hybrid_decision(
            hybrid_decision,
            threat_type=matched_threat_type,
        )

        response_data["prediction"] = final_prediction
        response_data["investigation_triggered"] = investigation_triggered
        response_data["investigation"] = investigation_result
        response_data["hybrid_decision"] = hybrid_decision
        response = URLResponse(**response_data)

        # 6. Save one canonical URL scan record, including the investigation
        # report when triggered. No second history row is created.
        save_scan(
            db=db,
            user_id=user.id,
            scan_type="URL",
            input_text=body.url,
            prediction=response.prediction,
            model=(
                "url_random_forest+threat_intel+agentic+hybrid"
                if investigation_triggered
                else "url_random_forest+threat_intel+hybrid"
            ),
            score=response.phishing_probability,
            score_type="phishing_probability",
            threshold=response.threshold,
            report_data=response.model_dump()
        )

        return response

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        logger.exception("URL prediction failed")

        raise HTTPException(
            status_code=500,
            detail="URL prediction failed. Please try again later."
        )


@app.post(
    "/predict/combined",
    response_model=CombinedScanResponse
)
@limiter.limit(settings.rate_limit)
def predict_combined(
    request: Request,
    body: CombinedScanRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """
    Analyse a complete SMS, email, or message together with
    every URL extracted from it. Existing ML models remain unchanged.
    """
    try:
        result = scan_combined_message(
            db=db,
            message=body.message,
            model=body.model
        )

        response = CombinedScanResponse(**result)

        # The overall risk is rule-based, not a calibrated probability.
        # Therefore, no numeric score or threshold is stored for this scan.
        save_scan(
            db=db,
            user_id=user.id,
            scan_type="COMBINED",
            input_text=body.message,
            prediction=response.overall_verdict,
            model=f"{response.text_analysis.model}+url_random_forest+threat_intel",
            score=None,
            score_type=None,
            threshold=None,
            report_data=response.model_dump()
        )

        return response

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        logger.exception("Combined scan failed")

        raise HTTPException(
            status_code=500,
            detail="Combined scan failed. Please try again later."
        )


@app.post("/investigate/url")
@limiter.limit(settings.rate_limit)
def investigate_url_endpoint(
    request: Request,
    body: URLInvestigationRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """
    Run a multi-tool URL investigation.

    Uses the existing URL model, threat intelligence,
    structural inspection, and evidence reconciliation.

    Does not visit or download website content.
    """

    try:
        result = investigate_url(
            db=db,
            url=body.url
        )

        assessment = result["assessment"]
        model_result = result.get("model_analysis") or {}
        exec_summary = result.get("execution_summary") or {}
        logger.info(
            "URL investigation finished: status=%s stop_reason=%s planner=%s duration_ms=%s ok=%s fail=%s verdict=%s",
            result.get("investigation_status"),
            result.get("stop_reason"),
            result.get("planner_mode"),
            result.get("duration_ms"),
            exec_summary.get("successful_tool_count"),
            exec_summary.get("failed_tool_count"),
            assessment.get("verdict"),
        )

        # Store the investigation in existing URL history.
        # The model probability remains separate from the
        # categorical investigation verdict.
        save_scan(
            db=db,
            user_id=user.id,
            scan_type="URL",
            input_text=body.url,
            prediction=assessment["verdict"],
            model="url_rf+threat_intel+investigation",
            score=model_result.get("phishing_probability"),
            score_type=(
                "phishing_probability"
                if model_result.get("phishing_probability") is not None
                else None
            ),
            threshold=model_result.get("threshold"),
            report_data=result
        )

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        logger.exception("URL investigation failed")

        raise HTTPException(
            status_code=500,
            detail="URL investigation failed. Please try again later."
        )

app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(history_router)
app.include_router(reports_router)

def save_scan(
    db: Session,
    user_id: int,
    scan_type: str,
    input_text: str,
    prediction: str,
    model: str = None,
    score: float = None,
    score_type: str = None,
    threshold: float = None,
    report_data: dict = None
):
    try:
        # Keep JSONB payloads portable even if a tool returns datetime-like values.
        safe_report_data = json.loads(json.dumps(report_data, default=str)) if report_data is not None else None
        record = ScanHistory(
            scan_type=scan_type,
            input_text=input_text,
            prediction=prediction,
            model=model,
            score=score,
            score_type=score_type,
            threshold=threshold,
            report_data=safe_report_data,
            user_id=user_id
        )

        db.add(record)
        db.commit()
        db.refresh(record)

        logger.info(
            "%s scan saved successfully. ID: %s",
            scan_type,
            record.id
        )

        return record

    except Exception:
        db.rollback()
        logger.exception("Failed to save %s scan to database", scan_type)
        return None
