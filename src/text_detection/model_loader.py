
import pickle
import joblib
import torch

from tensorflow.keras.models import load_model
from transformers import AutoTokenizer, AutoModelForSequenceClassification

from .config import (
    SVM_MODEL_PATH,
    BILSTM_MODEL_PATH,
    BILSTM_TOKENIZER_PATH,
    DISTILBERT_MODEL_PATH
)


class TextModelLoader:
    def __init__(self):
        self.svm_model = None
        self.bilstm_model = None
        self.bilstm_tokenizer = None
        self.distilbert_model = None
        self.distilbert_tokenizer = None

        self.device = torch.device("cpu")

    def load_svm(self):
        if self.svm_model is None:
            self.svm_model = joblib.load(SVM_MODEL_PATH)
        return self.svm_model

    def load_bilstm(self):
        if self.bilstm_model is None:
            self.bilstm_model = load_model(BILSTM_MODEL_PATH)

            with open(BILSTM_TOKENIZER_PATH, "rb") as file:
                self.bilstm_tokenizer = pickle.load(file)

        return self.bilstm_model, self.bilstm_tokenizer

    def load_distilbert(self):
        if self.distilbert_model is None:
            self.distilbert_tokenizer = AutoTokenizer.from_pretrained(
                DISTILBERT_MODEL_PATH,
                local_files_only=True
            )

            self.distilbert_model = AutoModelForSequenceClassification.from_pretrained(
                DISTILBERT_MODEL_PATH,
                local_files_only=True
            )

            self.distilbert_model.to(self.device)
            self.distilbert_model.eval()

        return self.distilbert_model, self.distilbert_tokenizer


# Shared loader instance
model_loader = TextModelLoader()
