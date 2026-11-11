"""Deterministic binary classification and probability calibration metrics."""

from __future__ import annotations

import math
from typing import Iterable

import numpy as np


def _validated(y_true: Iterable[int], probabilities: Iterable[float]):
    y = np.asarray(list(y_true), dtype=np.int8)
    p = np.asarray(list(probabilities), dtype=np.float64)
    if y.ndim != 1 or p.ndim != 1 or len(y) != len(p) or not len(y):
        raise ValueError("Labels and probabilities must be non-empty one-dimensional arrays of equal length.")
    if not np.isin(y, [0, 1]).all():
        raise ValueError("Labels must be binary: 0 or 1.")
    if not np.isfinite(p).all() or ((p < 0) | (p > 1)).any():
        raise ValueError("Probabilities must be finite values in [0, 1].")
    return y, p


def _safe_ratio(numerator: float, denominator: float) -> float | None:
    return float(numerator / denominator) if denominator else None


def roc_auc(y_true: Iterable[int], probabilities: Iterable[float]) -> float | None:
    y, p = _validated(y_true, probabilities)
    positives = int(y.sum())
    negatives = len(y) - positives
    if not positives or not negatives:
        return None
    order = np.argsort(p, kind="mergesort")
    ranks = np.empty(len(p), dtype=np.float64)
    start = 0
    while start < len(order):
        end = start + 1
        while end < len(order) and p[order[end]] == p[order[start]]:
            end += 1
        ranks[order[start:end]] = (start + 1 + end) / 2.0
        start = end
    positive_rank_sum = float(ranks[y == 1].sum())
    return (positive_rank_sum - positives * (positives + 1) / 2) / (positives * negatives)


def legacy_roc_auc_without_tie_averaging(y_true: Iterable[int], probabilities: Iterable[float]) -> float | None:
    """Reproduce the historical trainer's rank formula for audit comparison only."""
    y, p = _validated(y_true, probabilities)
    positives = int(y.sum())
    negatives = len(y) - positives
    if not positives or not negatives:
        return None
    order = np.argsort(p)
    sorted_labels = y[order]
    positive_ranks = np.where(sorted_labels == 1)[0] + 1
    return float((positive_ranks.sum() - positives * (positives + 1) / 2) / (positives * negatives))


def pr_auc(y_true: Iterable[int], probabilities: Iterable[float]) -> float | None:
    """Trapezoidal precision-recall AUC over unique score thresholds."""
    y, p = _validated(y_true, probabilities)
    positives = int(y.sum())
    if not positives:
        return None
    order = np.argsort(-p, kind="mergesort")
    sorted_y, sorted_p = y[order], p[order]
    tp = fp = 0
    recall_points = [0.0]
    precision_points = [1.0]
    for index, (label, score) in enumerate(zip(sorted_y, sorted_p)):
        tp += int(label == 1)
        fp += int(label == 0)
        if index == len(sorted_p) - 1 or sorted_p[index + 1] != score:
            recall_points.append(tp / positives)
            precision_points.append(tp / (tp + fp))
    return float(np.trapezoid(np.asarray(precision_points), np.asarray(recall_points)))


def classification_metrics(y_true: Iterable[int], probabilities: Iterable[float], threshold: float = 0.5) -> dict:
    y, p = _validated(y_true, probabilities)
    if not 0 <= threshold <= 1:
        raise ValueError("Threshold must be in [0, 1].")
    predicted = p >= threshold
    result = confusion_metrics(y, predicted)
    result.update({
        "threshold": float(threshold), "roc_auc": roc_auc(y, p),
        "pr_auc_trapezoidal": pr_auc(y, p),
    })
    return result


def confusion_metrics(y_true: Iterable[int], predicted_phishing: Iterable[bool]) -> dict:
    y = np.asarray(list(y_true), dtype=np.int8)
    predicted = np.asarray(list(predicted_phishing), dtype=bool)
    if y.ndim != 1 or predicted.ndim != 1 or len(y) != len(predicted) or not len(y) or not np.isin(y, [0, 1]).all():
        raise ValueError("Labels and binary predictions must be non-empty one-dimensional arrays of equal length.")
    actual = y == 1
    tp = int(np.count_nonzero(predicted & actual))
    tn = int(np.count_nonzero(~predicted & ~actual))
    fp = int(np.count_nonzero(predicted & ~actual))
    fn = int(np.count_nonzero(~predicted & actual))
    precision = _safe_ratio(tp, tp + fp)
    recall = _safe_ratio(tp, tp + fn)
    specificity = _safe_ratio(tn, tn + fp)
    f1 = _safe_ratio(2 * tp, 2 * tp + fp + fn)
    return {
        "n": len(y), "positive": int(actual.sum()), "negative": int((~actual).sum()),
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": (tp + tn) / len(y), "precision": precision, "recall": recall,
        "specificity": specificity, "f1": f1,
        "false_positive_rate": _safe_ratio(fp, fp + tn), "false_negative_rate": _safe_ratio(fn, fn + tp),
    }


def calibration_bins(y_true: Iterable[int], probabilities: Iterable[float], bins: int = 10) -> list[dict]:
    y, p = _validated(y_true, probabilities)
    if bins < 1:
        raise ValueError("bins must be positive.")
    assignments = np.minimum((p * bins).astype(int), bins - 1)
    result = []
    for index in range(bins):
        mask = assignments == index
        count = int(mask.sum())
        result.append({
            "bin": index, "lower": index / bins, "upper": (index + 1) / bins, "count": count,
            "mean_predicted": float(p[mask].mean()) if count else None,
            "observed_phishing_rate": float(y[mask].mean()) if count else None,
        })
    return result


def calibration_metrics(y_true: Iterable[int], probabilities: Iterable[float], bins: int = 10) -> dict:
    y, p = _validated(y_true, probabilities)
    eps = np.finfo(np.float64).eps
    clipped = np.clip(p, eps, 1 - eps)
    rows = calibration_bins(y, p, bins)
    ece = sum(row["count"] / len(y) * abs(row["mean_predicted"] - row["observed_phishing_rate"]) for row in rows if row["count"])
    return {
        "n": len(y),
        "brier_score": float(np.mean((p - y) ** 2)),
        "log_loss": float(-np.mean(y * np.log(clipped) + (1 - y) * np.log(1 - clipped))),
        "ece_equal_width": float(ece),
        "bins": rows,
        "probability_distribution": {
            "min": float(p.min()), "p05": float(np.quantile(p, .05)), "p25": float(np.quantile(p, .25)),
            "median": float(np.quantile(p, .5)), "p75": float(np.quantile(p, .75)),
            "p95": float(np.quantile(p, .95)), "max": float(p.max()),
        },
    }


def stable_json_value(value):
    """Convert NumPy scalars and non-finite metrics to JSON-safe values."""
    if isinstance(value, dict):
        return {str(k): stable_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [stable_json_value(v) for v in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating, float)):
        return float(value) if math.isfinite(float(value)) else None
    return value
