from pathlib import Path
import json

import numpy as np
import pandas as pd
from ucimlrepo import fetch_ucirepo

from ml.inference.url_features import (
    extract_url_features,
    FEATURE_COLUMNS,
)


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[2]

MODEL_DIR = BASE_DIR / "ml" / "url_model"
EVALUATION_DIR = BASE_DIR / "ml" / "evaluation"

MODEL_DIR.mkdir(parents=True, exist_ok=True)
EVALUATION_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# LOGISTIC REGRESSION
# ============================================================

def sigmoid(z):
    z = np.clip(z, -50, 50)

    return 1.0 / (
        1.0 + np.exp(-z)
    )


def train_logistic_regression(
    X,
    y,
    learning_rate=0.05,
    epochs=1000,
    l2=0.001,
):

    n_samples, n_features = X.shape

    weights = np.zeros(
        n_features,
        dtype=np.float64,
    )

    bias = 0.0

    # Balanced class weights
    positive_count = np.sum(y == 1)
    negative_count = np.sum(y == 0)

    positive_weight = (
        n_samples
        / (2.0 * positive_count)
    )

    negative_weight = (
        n_samples
        / (2.0 * negative_count)
    )

    sample_weights = np.where(
        y == 1,
        positive_weight,
        negative_weight,
    )

    for epoch in range(epochs):

        logits = (
            X @ weights
            + bias
        )

        probabilities = sigmoid(
            logits
        )

        errors = probabilities - y

        weighted_errors = (
            errors * sample_weights
        )

        gradient_weights = (
            X.T @ weighted_errors
        ) / n_samples

        gradient_weights += (
            l2 * weights
        )

        gradient_bias = (
            np.sum(weighted_errors)
            / n_samples
        )

        weights -= (
            learning_rate
            * gradient_weights
        )

        bias -= (
            learning_rate
            * gradient_bias
        )

        if (epoch + 1) % 100 == 0:

            loss = -np.mean(
                sample_weights
                * (
                    y
                    * np.log(
                        probabilities
                        + 1e-9
                    )
                    +
                    (1 - y)
                    * np.log(
                        1
                        - probabilities
                        + 1e-9
                    )
                )
            )

            loss += (
                l2 / 2
            ) * np.sum(
                weights ** 2
            )

            print(
                f"Epoch {epoch + 1:4d} | "
                f"Loss: {loss:.6f}"
            )

    return weights, bias


# ============================================================
# METRICS
# ============================================================

def calculate_metrics(
    y_true,
    probabilities,
):

    predictions = (
        probabilities >= 0.5
    ).astype(int)

    tp = np.sum(
        (y_true == 1)
        & (predictions == 1)
    )

    tn = np.sum(
        (y_true == 0)
        & (predictions == 0)
    )

    fp = np.sum(
        (y_true == 0)
        & (predictions == 1)
    )

    fn = np.sum(
        (y_true == 1)
        & (predictions == 0)
    )

    accuracy = (
        (tp + tn)
        / len(y_true)
    )

    precision = (
        tp / (tp + fp)
        if (tp + fp) > 0
        else 0.0
    )

    recall = (
        tp / (tp + fn)
        if (tp + fn) > 0
        else 0.0
    )

    f1 = (
        2 * precision * recall
        / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    # ROC-AUC using rank ordering
    order = np.argsort(
        probabilities
    )

    sorted_labels = y_true[order]

    positive_ranks = (
        np.where(
            sorted_labels == 1
        )[0] + 1
    )

    positive_count = np.sum(
        y_true == 1
    )

    negative_count = np.sum(
        y_true == 0
    )

    if (
        positive_count > 0
        and negative_count > 0
    ):

        auc = (
            np.sum(positive_ranks)
            -
            positive_count
            * (positive_count + 1)
            / 2
        ) / (
            positive_count
            * negative_count
        )

    else:

        auc = 0.0

    return {
        "accuracy": float(
            accuracy
        ),
        "precision": float(
            precision
        ),
        "recall": float(
            recall
        ),
        "f1": float(
            f1
        ),
        "roc_auc": float(
            auc
        ),
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
    }


# ============================================================
# LOAD DATASET
# ============================================================

print("=" * 70)
print("SPOT THE FAKE - URL ML MODEL")
print("=" * 70)

print(
    "\nLoading PhiUSIIL dataset..."
)

dataset = fetch_ucirepo(
    id=967
)

raw_features = (
    dataset.data.features
)

raw_targets = (
    dataset.data.targets
)

print(
    f"Original dataset: "
    f"{len(raw_features):,} rows"
)


# ============================================================
# TARGET
# ============================================================

if isinstance(
    raw_targets,
    pd.DataFrame,
):

    raw_targets = (
        raw_targets.iloc[:, 0]
    )

raw_targets = pd.to_numeric(
    raw_targets,
    errors="coerce",
)

# UCI:
# 0 = phishing
# 1 = legitimate
#
# Our model:
# 0 = legitimate
# 1 = phishing

raw_targets = (
    1 - raw_targets
)


# ============================================================
# BUILD FEATURES FROM RAW URL
# ============================================================

print(
    "\nExtracting URL features..."
)

rows = []
targets = []

seen_urls = set()

total = len(
    raw_features
)

for index, row in raw_features.iterrows():

    url = row["URL"]

    if not isinstance(
        url,
        str,
    ):
        continue

    url = url.strip()

    if not url:
        continue

    # Remove duplicate URLs
    if url in seen_urls:
        continue

    seen_urls.add(url)

    try:

        features = (
            extract_url_features(
                url
            )
        )

        rows.append(
            [
                features[column]
                for column
                in FEATURE_COLUMNS
            ]
        )

        targets.append(
            int(
                raw_targets.iloc[
                    index
                ]
            )
        )

    except Exception as error:

        print(
            f"Skipping URL at "
            f"index {index}: {error}"
        )

    if (
        len(seen_urls) % 25000
        == 0
    ):

        print(
            f"Processed "
            f"{len(seen_urls):,}"
            f"/{total:,} URLs"
        )


X = np.array(
    rows,
    dtype=np.float64,
)

y = np.array(
    targets,
    dtype=np.int64,
)


print(
    f"\nFinal dataset: "
    f"{len(X):,} rows"
)

print(
    "\nLegitimate:",
    np.sum(y == 0)
)

print(
    "Phishing:",
    np.sum(y == 1)
)


# ============================================================
# STRATIFIED SPLIT
# ============================================================

rng = np.random.default_rng(
    42
)

train_indices = []
test_indices = []

test_ratio = 0.20

for class_value in [0, 1]:

    indices = np.where(
        y == class_value
    )[0]

    rng.shuffle(indices)

    test_count = int(
        len(indices)
        * test_ratio
    )

    test_indices.extend(
        indices[:test_count]
    )

    train_indices.extend(
        indices[test_count:]
    )

train_indices = np.array(
    train_indices
)

test_indices = np.array(
    test_indices
)

rng.shuffle(
    train_indices
)

rng.shuffle(
    test_indices
)


X_train = X[
    train_indices
]

X_test = X[
    test_indices
]

y_train = y[
    train_indices
]

y_test = y[
    test_indices
]


print(
    f"\nTraining samples: "
    f"{len(X_train):,}"
)

print(
    f"Testing samples: "
    f"{len(X_test):,}"
)


# ============================================================
# STANDARDIZATION
# ============================================================

mean = X_train.mean(
    axis=0
)

std = X_train.std(
    axis=0
)

std[
    std == 0
] = 1.0


X_train_scaled = (
    X_train - mean
) / std

X_test_scaled = (
    X_test - mean
) / std


# ============================================================
# TRAIN
# ============================================================

print(
    "\nTraining logistic regression..."
)

weights, bias = (
    train_logistic_regression(
        X_train_scaled,
        y_train,
        learning_rate=0.05,
        epochs=1000,
        l2=0.001,
    )
)


# ============================================================
# EVALUATION
# ============================================================

test_probabilities = sigmoid(
    X_test_scaled @ weights
    + bias
)

metrics = calculate_metrics(
    y_test,
    test_probabilities,
)


print(
    "\n"
    + "=" * 70
)

print(
    "MODEL EVALUATION"
)

print(
    "=" * 70
)

print(
    f"\nAccuracy : "
    f"{metrics['accuracy']:.4f}"
)

print(
    f"Precision: "
    f"{metrics['precision']:.4f}"
)

print(
    f"Recall   : "
    f"{metrics['recall']:.4f}"
)

print(
    f"F1 Score : "
    f"{metrics['f1']:.4f}"
)

print(
    f"ROC-AUC  : "
    f"{metrics['roc_auc']:.4f}"
)

print(
    "\nConfusion Matrix"
)

print(
    f"TN: {metrics['tn']}"
)

print(
    f"FP: {metrics['fp']}"
)

print(
    f"FN: {metrics['fn']}"
)

print(
    f"TP: {metrics['tp']}"
)


# ============================================================
# FEATURE IMPORTANCE
# ============================================================

importance = pd.DataFrame(
    {
        "feature":
            FEATURE_COLUMNS,

        "coefficient":
            weights,

        "absolute_coefficient":
            np.abs(weights),
    }
).sort_values(
    by="absolute_coefficient",
    ascending=False,
)


importance_path = (
    EVALUATION_DIR
    / "feature_importance.csv"
)

importance.to_csv(
    importance_path,
    index=False,
)


# ============================================================
# SAVE MODEL
# ============================================================

model_path = (
    MODEL_DIR
    / "url_phishing_model.npz"
)

np.savez(
    model_path,
    weights=weights,
    bias=np.array(
        [bias]
    ),
    mean=mean,
    std=std,
)


# ============================================================
# SAVE METADATA
# ============================================================

metadata = {
    "model_type":
        "NumPy Logistic Regression",

    "dataset":
        "PhiUSIIL Phishing URL Dataset",

    "uci_dataset_id":
        967,

    "feature_source":
        "Raw URL + custom feature extractor",

    "target_mapping": {
        "0":
            "legitimate",
        "1":
            "phishing",
    },

    "features":
        FEATURE_COLUMNS,

    "test_size":
        0.20,

    "random_state":
        42,

    "metrics":
        metrics,
}


metadata_path = (
    MODEL_DIR
    / "metadata.json"
)

with open(
    metadata_path,
    "w",
    encoding="utf-8",
) as file:

    json.dump(
        metadata,
        file,
        indent=4,
    )


# ============================================================
# COMPLETE
# ============================================================

print(
    "\n"
    + "=" * 70
)

print(
    "TRAINING COMPLETE"
)

print(
    "=" * 70
)

print(
    "\nModel:"
)

print(
    model_path
)

print(
    "\nMetadata:"
)

print(
    metadata_path
)

print(
    "\nFeature importance:"
)

print(
    importance_path
)