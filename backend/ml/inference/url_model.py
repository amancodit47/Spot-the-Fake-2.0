from pathlib import Path

import numpy as np

from ml.inference.url_features import (
    FEATURE_COLUMNS,
    extract_url_features,
)


BASE_DIR = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    BASE_DIR
    / "ml"
    / "url_model"
    / "url_phishing_model.npz"
)


class URLPhishingModel:

    def __init__(self, model_path=MODEL_PATH):

        if not model_path.exists():
            raise FileNotFoundError(
                f"Model not found: {model_path}"
            )

        model = np.load(model_path)

        self.weights = model["weights"]
        self.bias = float(model["bias"][0])
        self.mean = model["mean"]
        self.std = model["std"]

    @staticmethod
    def sigmoid(value):

        value = np.clip(
            value,
            -50,
            50,
        )

        return 1.0 / (
            1.0 + np.exp(-value)
        )

    def predict(self, url: str) -> dict:

        features = extract_url_features(url)

        values = np.array(
            [
                features[column]
                for column in FEATURE_COLUMNS
            ],
            dtype=np.float64,
        )

        # Safety check: training and inference
        # must use exactly the same number of features.
        if len(values) != len(self.mean):
            raise ValueError(
                f"Feature mismatch: "
                f"extracted={len(values)}, "
                f"model={len(self.mean)}"
            )

        # Prevent division by zero.
        safe_std = np.where(
            self.std == 0,
            1.0,
            self.std,
        )

        # Standardize using statistics learned
        # during training.
        values = (
            values - self.mean
        ) / safe_std

        logit = (
            values @ self.weights
            + self.bias
        )

        phishing_probability = self.sigmoid(
            logit
        )

        return {
            "phishing_probability": round(
                float(phishing_probability),
                6,
            ),
            "legitimate_probability": round(
                float(
                    1.0
                    - phishing_probability
                ),
                6,
            ),
            "features": features,
        }


url_phishing_model = URLPhishingModel()