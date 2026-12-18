
from typing import Literal, Optional
from pydantic import BaseModel, Field


class TextPredictionRequest(BaseModel):
    message: str = Field(
        ...,
        min_length=1,
        description="SMS message to analyze"
    )

    model: Literal["svm", "bilstm", "distilbert"] = "distilbert"


class TextPredictionResponse(BaseModel):
    model: str
    prediction: Literal["spam", "ham"]
    spam_probability: Optional[float] = None
    decision_score: Optional[float] = None
