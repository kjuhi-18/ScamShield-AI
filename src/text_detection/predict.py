
import numpy as np
import torch

from tensorflow.keras.preprocessing.sequence import pad_sequences

from .model_loader import model_loader
from .config import (
    DEFAULT_MODEL,
    BILSTM_MAX_LEN,
    BILSTM_THRESHOLD,
    DISTILBERT_THRESHOLD
)


def predict_spam(message: str, model_name: str = DEFAULT_MODEL):

    if not isinstance(message, str) or not message.strip():
        raise ValueError("Message cannot be empty.")

    model_name = model_name.lower().strip()

    if model_name == "svm":
        model = model_loader.load_svm()

        prediction = str(model.predict([message])[0]).lower()
        decision_score = float(model.decision_function([message])[0])

        return {
            "model": "svm",
            "prediction": prediction,
            "decision_score": decision_score
        }

    elif model_name == "bilstm":
        model, tokenizer = model_loader.load_bilstm()

        sequence = tokenizer.texts_to_sequences([message])
        padded = pad_sequences(
            sequence,
            maxlen=BILSTM_MAX_LEN,
            padding="post",
            truncating="post"
        )

        spam_probability = float(
            model.predict(padded, verbose=0)[0][0]
        )

        prediction = (
            "spam" if spam_probability >= BILSTM_THRESHOLD else "ham"
        )

        return {
            "model": "bilstm",
            "prediction": prediction,
            "spam_probability": spam_probability
        }

    elif model_name == "distilbert":
        model, tokenizer = model_loader.load_distilbert()

        inputs = tokenizer(
            message,
            truncation=True,
            padding="max_length",
            max_length=128,
            return_tensors="pt"
        )

        inputs = {key: value.to(model_loader.device)
                  for key, value in inputs.items()}

        with torch.no_grad():
            outputs = model(**inputs)
            probabilities = torch.softmax(outputs.logits, dim=1)

        spam_probability = float(probabilities[0][1].item())

        prediction = (
            "spam" if spam_probability >= DISTILBERT_THRESHOLD else "ham"
        )

        return {
            "model": "distilbert",
            "prediction": prediction,
            "spam_probability": spam_probability
        }

    else:
        raise ValueError(
            f"Unsupported model: {model_name}. "
            "Choose svm, bilstm, or distilbert."
        )
