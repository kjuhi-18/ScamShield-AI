
import pandas as pd

from .feature_extractor import extract_url_features
from .model_loader import load_url_artifacts


def predict_url(url: str) -> dict:

    # Load model artifacts
    model, feature_names, threshold = load_url_artifacts()

    # Extract URL features
    features = extract_url_features(url)

    # Arrange features in training order
    input_data = pd.DataFrame(
        [features],
        columns=feature_names
    )

    # Predict phishing probability
    phishing_probability = float(
        model.predict_proba(input_data)[0, 1]
    )

    # Apply optimised threshold
    prediction = (
        "phishing"
        if phishing_probability >= threshold
        else "legitimate"
    )

    return {
        "url": url,
        "prediction": prediction,
        "phishing_probability": round(phishing_probability, 6),
        "threshold": threshold
    }
