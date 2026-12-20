
import logging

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
from backend.history import router as history_router
from backend.config import settings
from src.url_detection.predict import predict_url
from src.url_detection.schemas import URLRequest, URLResponse
from fastapi import Depends
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import ScanHistory

# Logging configuration
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("scamshield")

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
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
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
    db: Session = Depends(get_db)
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
            scan_type="SMS",
            input_text=body.message,
            prediction=response.prediction,
            model=response.model,
            score=score,
            score_type=score_type if score is not None else None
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
    db: Session = Depends(get_db)
):
    try:
        result = predict_url(body.url)

        response = URLResponse(**result)

        save_scan(
            db=db,
            scan_type="URL",
            input_text=body.url,
            prediction=response.prediction,
            model="url_random_forest",
            score=response.phishing_probability,
            score_type="phishing_probability",
            threshold=response.threshold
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
app.include_router(history_router)

def save_scan(
    db: Session,
    scan_type: str,
    input_text: str,
    prediction: str,
    model: str = None,
    score: float = None,
    score_type: str = None,
    threshold: float = None
):
    try:
        record = ScanHistory(
            scan_type=scan_type,
            input_text=input_text,
            prediction=prediction,
            model=model,
            score=score,
            score_type=score_type,
            threshold=threshold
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
