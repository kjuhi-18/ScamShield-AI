
from typing import Literal
from pydantic import BaseModel, Field


class CombinedScanRequest(BaseModel):
    message: str = Field(
        ...,
        min_length=1,
        max_length=30000,
        description="Complete SMS, email or message to analyse"
    )

    model: Literal["svm", "bilstm", "distilbert"] = "distilbert"


class TextAnalysisResult(BaseModel):
    model: str
    prediction: str
    spam_probability: float | None = None
    decision_score: float | None = None


class CombinedURLResult(BaseModel):
    url: str
    prediction: str
    phishing_probability: float | None = None
    threshold: float | None = None

    threat_intel_verdict: str = "not_checked"
    threat_intel_status: str = "not_checked"
    threat_type: str | None = None
    threat_intel_sources: list[dict] = Field(default_factory=list)

    exact_match: bool = False
    confirmed_match: bool = False
    domain_match_count: int = 0
        # Automatic agentic investigation
    investigation_triggered: bool = False
    investigation: dict | None = None
    investigation_verdict: str | None = None
    investigation_risk_level: str | None = None
    hybrid_decision: dict | None = None


class CombinedScanResponse(BaseModel):
    message: str

    overall_risk: Literal[
        "high",
        "moderate",
        "low",
        "inconclusive"
    ]

    overall_verdict: str

    text_analysis: TextAnalysisResult

    extracted_url_count: int
    url_results: list[CombinedURLResult] = Field(default_factory=list)

    risk_reasons: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)

    limitations: list[str] = Field(default_factory=list)
