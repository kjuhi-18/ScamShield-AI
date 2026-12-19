
from typing import Literal, Optional

from pydantic import BaseModel, Field, validator


class TextPredictionRequest(BaseModel):
    message: str = Field(
        ...,
        min_length=1,
        max_length=10000,
        description="SMS message to analyze"
    )

    model: Literal["svm", "bilstm", "distilbert"] = "distilbert"

    @validator("message")
    def validate_message(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("SMS message cannot be empty or contain only whitespace.")

        return value


class TextPredictionResponse(BaseModel):
    model: str
    prediction: Literal["spam", "ham"]
    spam_probability: Optional[float] = None
    decision_score: Optional[float] = None
