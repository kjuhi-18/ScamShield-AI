
import pandas as pd

from .feature_extractor import extract_url_features
from .model_loader import load_url_artifacts


def predict_url(url: str) -> dict:

    model, feature_names, threshold = load_url_artifacts()

    features = extract_url_features(url)

    # Validate the feature schema before inference
    extracted_features = set(features.keys())
    expected_features = set(feature_names)

    missing_features = expected_features - extracted_features
    unexpected_features = extracted_features - expected_features

    if missing_features or unexpected_features:
        raise ValueError(
            "URL feature schema mismatch. "
            f"Missing: {sorted(missing_features)}; "
            f"Unexpected: {sorted(unexpected_features)}"
        )

    # Preserve the exact training feature order
    input_data = pd.DataFrame(
        [[features[name] for name in feature_names]],
        columns=feature_names
    )

    phishing_class = 1
    classes = list(model.classes_)

    if phishing_class not in classes:
        raise ValueError(
            f"Phishing class {phishing_class} not found "
            f"in model classes: {classes}"
        )

    phishing_index = classes.index(phishing_class)

    phishing_probability = float(
        model.predict_proba(input_data)[0, phishing_index]
    )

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
