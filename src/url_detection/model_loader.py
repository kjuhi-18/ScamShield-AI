
import json
import joblib

from functools import lru_cache

from .config import (
    MODEL_PATH,
    FEATURES_PATH,
    METADATA_PATH
)


@lru_cache(maxsize=1)
def load_url_artifacts():

    model = joblib.load(MODEL_PATH)
    feature_names = joblib.load(FEATURES_PATH)

    with open(METADATA_PATH, "r") as file:
        metadata = json.load(file)

    threshold = metadata["prediction_threshold"]

    return model, feature_names, threshold
