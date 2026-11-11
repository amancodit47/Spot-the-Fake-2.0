"""Dataset acquisition and diagnostics; never writes into production ML paths."""

from __future__ import annotations

import hashlib
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np


class DatasetUnavailable(RuntimeError):
    pass


def fetch_uci_dataset():
    try:
        from ucimlrepo import fetch_ucirepo
        dataset = fetch_ucirepo(id=967)
    except Exception as exc:
        raise DatasetUnavailable(f"UCI dataset 967 could not be retrieved: {type(exc).__name__}: {exc}") from exc
    features = dataset.data.features
    targets = dataset.data.targets
    if "URL" not in features or len(features) != len(targets):
        raise DatasetUnavailable("UCI dataset 967 response has an unexpected URL/target schema.")
    raw_labels = targets.iloc[:, 0].to_numpy()
    return features["URL"].astype(str).to_numpy(), raw_labels, {
        "source": "UCI Machine Learning Repository dataset 967",
        "citation": "Prasad & Chandra (2024), PhiUSIIL Phishing URL (Website), DOI 10.1016/j.cose.2023.103545",
        "source_version": "Not version-pinned by ucimlrepo response; source data hash unavailable",
    }


def load_csv(path: str | Path, label_column: str | None = None):
    try:
        import pandas as pd
        frame = pd.read_csv(path)
    except Exception as exc:
        raise DatasetUnavailable(f"Could not read dataset CSV: {type(exc).__name__}: {exc}") from exc
    if "URL" not in frame:
        raise DatasetUnavailable("CSV must contain a URL column.")
    label = label_column or next((name for name in ("label", "Label", "target", "Target", "class", "Class") if name in frame), None)
    if label is None:
        raise DatasetUnavailable("Could not identify target column; pass --label-column explicitly.")
    return frame["URL"].astype(str).to_numpy(), frame[label].to_numpy(), {
        "source": str(Path(path).resolve()), "source_version": "Caller-provided file",
        "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(), "label_column": label,
    }


def map_source_labels(raw_labels):
    raw = np.asarray(raw_labels)
    try:
        numeric = raw.astype(np.int64)
    except (TypeError, ValueError) as exc:
        raise DatasetUnavailable("Dataset targets are not numeric 0/1 labels.") from exc
    if not np.isin(numeric, [0, 1]).all():
        raise DatasetUnavailable("Dataset target values must be 0/1 as documented by the training script.")
    # UCI PhiUSIIL uses 0=phishing, 1=legitimate; the production model uses 1=phishing.
    return (1 - numeric).astype(np.int8)


def inspect_rows(urls, labels) -> dict:
    """Report exact duplicates, conflicting labels and malformed URL rows."""
    urls = [str(url).strip() for url in urls]
    labels = np.asarray(labels, dtype=np.int8)
    if len(urls) != len(labels):
        raise ValueError("URL and label lengths differ")
    seen: dict[str, int] = {}
    duplicate_rows = 0
    conflicting_duplicate_rows = 0
    malformed_rows = []
    for index, url in enumerate(urls):
        if url in seen:
            duplicate_rows += 1
            if labels[seen[url]] != labels[index]:
                conflicting_duplicate_rows += 1
        else:
            seen[url] = index
        try:
            parsed = urlsplit(url if "://" in url else "https://" + url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                malformed_rows.append(index)
        except ValueError:
            malformed_rows.append(index)
    unique_first = list(seen)
    unique_labels = np.asarray([labels[seen[url]] for url in unique_first], dtype=np.int8)
    return {
        "rows": len(urls), "unique_exact_urls": len(unique_first), "duplicate_rows": duplicate_rows,
        "conflicting_duplicate_rows": conflicting_duplicate_rows, "malformed_rows": len(malformed_rows),
        "malformed_row_indices_sample": malformed_rows[:100],
        "raw_phishing": int(labels.sum()), "raw_legitimate": int(len(labels) - labels.sum()),
        "first_occurrence_phishing": int(unique_labels.sum()),
        "first_occurrence_legitimate": int(len(unique_labels) - unique_labels.sum()),
    }


def deduplicate_first_occurrence(urls, labels):
    """Match the current trainer's exact-URL first-seen deduplication behavior."""
    keep, seen = [], set()
    for index, url in enumerate(urls):
        value = str(url).strip()
        if not value or value in seen:
            continue
        seen.add(value)
        keep.append(index)
    return [str(urls[i]).strip() for i in keep], np.asarray(labels, dtype=np.int8)[keep], np.asarray(keep, dtype=np.int64)
