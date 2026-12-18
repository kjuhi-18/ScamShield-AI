from pathlib import Path

# Project root directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Artifact directories
ARTIFACTS_DIR = BASE_DIR / "artifacts"
TEXT_MODEL_DIR = ARTIFACTS_DIR / "text_model"

# Individual model paths
SVM_MODEL_PATH = TEXT_MODEL_DIR / "linear_svm_pipeline.pkl"

BILSTM_MODEL_PATH = (
    TEXT_MODEL_DIR / "bilstm_spam_detector.keras"
)

BILSTM_TOKENIZER_PATH = (
    TEXT_MODEL_DIR / "bilstm_tokenizer.pkl"
)

DISTILBERT_MODEL_PATH = (
    TEXT_MODEL_DIR / "distilbert_spam_detector"
)

# Default inference configuration
DEFAULT_MODEL = "distilbert"
BILSTM_MAX_LEN = 33
BILSTM_THRESHOLD = 0.5
DISTILBERT_THRESHOLD = 0.5

# Available models
AVAILABLE_MODELS = [
    "svm",
    "bilstm",
    "distilbert"
]