
from fastapi import FastAPI, HTTPException

from src.text_detection.predict import predict_spam
from src.text_detection.schemas import (
    TextPredictionRequest,
    TextPredictionResponse
)

app = FastAPI(
    title="ScamShield AI",
    description="AI-powered SMS spam detection API",
    version="1.0.0"
)


@app.get("/")
def home():
    return {
        "message": "Welcome to ScamShield AI API",
        "status": "running"
    }


@app.post(
    "/predict/text",
    response_model=TextPredictionResponse
)
def predict_text(request: TextPredictionRequest):

    try:
        result = predict_spam(
            request.message,
            request.model
        )

        return TextPredictionResponse(**result)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )
