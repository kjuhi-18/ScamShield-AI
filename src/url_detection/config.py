from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]

ARTIFACT_DIR = BASE_DIR / "artifacts" / "url_model"

MODEL_PATH = ARTIFACT_DIR / "url_random_forest.joblib"

FEATURES_PATH = ARTIFACT_DIR / "url_feature_names.joblib"

METADATA_PATH = ARTIFACT_DIR / "url_model_metadata.json"