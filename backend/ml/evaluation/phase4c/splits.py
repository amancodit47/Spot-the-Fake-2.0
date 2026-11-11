"""Deterministic URL and registered-domain split helpers."""

from __future__ import annotations

import ipaddress
import hashlib
from collections import defaultdict
from urllib.parse import urlsplit

import numpy as np

from app.services.domain_intelligence import get_registered_domain


def registered_domain_group(url: str) -> str:
    try:
        parsed = urlsplit(url if "://" in url else "https://" + url)
        host = (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        host = ""
    if not host:
        return "invalid:" + hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()
    try:
        return "ip:" + ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    try:
        domain = get_registered_domain(url)
    except Exception:
        domain = ""
    if domain:
        return "domain:" + domain
    return "host:" + host


def reproduce_legacy_random_split(labels, test_size: float = 0.2, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Mirror the training script's per-class shuffled row split exactly."""
    y = np.asarray(labels, dtype=np.int8)
    if y.ndim != 1 or len(y) == 0 or not np.isin(y, [0, 1]).all():
        raise ValueError("labels must be a non-empty one-dimensional binary array")
    if not 0 < test_size < 1:
        raise ValueError("test_size must be between zero and one")
    rng = np.random.default_rng(seed)
    train, test = [], []
    for class_value in (0, 1):
        indices = np.where(y == class_value)[0]
        rng.shuffle(indices)
        test_count = int(len(indices) * test_size)
        test.extend(indices[:test_count])
        train.extend(indices[test_count:])
    train = np.asarray(train, dtype=np.int64)
    test = np.asarray(test, dtype=np.int64)
    rng.shuffle(train)
    rng.shuffle(test)
    return train, test


def grouped_three_way_split(urls, labels, ratios=(0.6, 0.2, 0.2), seed: int = 42) -> dict[str, np.ndarray]:
    """Greedily assign whole registered domains to train/calibration/final sets."""
    urls = list(urls)
    y = np.asarray(labels, dtype=np.int8)
    names = ("train", "calibration", "final")
    ratios = np.asarray(ratios, dtype=np.float64)
    if len(urls) != len(y) or len(y) == 0 or not np.isin(y, [0, 1]).all():
        raise ValueError("URLs and binary labels must be non-empty and have equal length")
    if ratios.shape != (3,) or (ratios <= 0).any() or not np.isclose(ratios.sum(), 1):
        raise ValueError("ratios must be three positive values summing to one")

    groups = defaultdict(list)
    for index, url in enumerate(urls):
        groups[registered_domain_group(url)].append(index)
    per_group = {group: np.bincount(y[indices], minlength=2) for group, indices in groups.items()}
    rng = np.random.default_rng(seed)
    tie_break = {group: float(rng.random()) for group in groups}
    ordered = sorted(groups, key=lambda g: (-len(groups[g]), tie_break[g], g))
    targets = ratios[:, None] * np.bincount(y, minlength=2)[None, :]
    totals = np.zeros((3, 2), dtype=np.float64)
    assigned = {name: [] for name in names}

    for group in ordered:
        counts = per_group[group]
        costs = []
        for split_index in range(3):
            candidate = totals.copy()
            candidate[split_index] += counts
            denom = np.maximum(targets, 1.0)
            costs.append(float(np.square((candidate - targets) / denom).sum()))
        chosen = int(np.argmin(costs))
        totals[chosen] += counts
        assigned[names[chosen]].extend(groups[group])

    result = {name: np.asarray(sorted(indices), dtype=np.int64) for name, indices in assigned.items()}
    group_sets = {name: {registered_domain_group(urls[i]) for i in indices} for name, indices in result.items()}
    if any(group_sets[a] & group_sets[b] for i, a in enumerate(names) for b in names[i + 1:]):
        raise RuntimeError("registered-domain leakage detected between grouped splits")
    if sum(map(len, result.values())) != len(urls):
        raise RuntimeError("split lost or duplicated rows")
    return result


def grouped_two_way_split(urls, labels, ratios=(0.5, 0.5), seed: int = 42) -> dict[str, np.ndarray]:
    """Split domain groups into calibration and final sets without overlap."""
    urls = list(urls)
    y = np.asarray(labels, dtype=np.int8)
    ratios = np.asarray(ratios, dtype=np.float64)
    if len(urls) != len(y) or len(y) == 0 or not np.isin(y, [0, 1]).all():
        raise ValueError("URLs and binary labels must be non-empty and have equal length")
    if ratios.shape != (2,) or (ratios <= 0).any() or not np.isclose(ratios.sum(), 1):
        raise ValueError("ratios must be two positive values summing to one")
    groups = defaultdict(list)
    for i, url in enumerate(urls):
        groups[registered_domain_group(url)].append(i)
    rng = np.random.default_rng(seed)
    tie = {group: float(rng.random()) for group in groups}
    ordered = sorted(groups, key=lambda g: (-len(groups[g]), tie[g], g))
    target = ratios[:, None] * np.bincount(y, minlength=2)[None, :]
    totals = np.zeros((2, 2), dtype=np.float64)
    assigned = [[], []]
    for group in ordered:
        counts = np.bincount(y[groups[group]], minlength=2)
        costs = []
        for index in range(2):
            candidate = totals.copy()
            candidate[index] += counts
            costs.append(float(np.square((candidate - target) / np.maximum(target, 1.0)).sum()))
        chosen = int(np.argmin(costs))
        totals[chosen] += counts
        assigned[chosen].extend(groups[group])
    result = {name: np.asarray(sorted(indices), dtype=np.int64) for name, indices in zip(("calibration", "final"), assigned)}
    cal_domains = {registered_domain_group(urls[i]) for i in result["calibration"]}
    final_domains = {registered_domain_group(urls[i]) for i in result["final"]}
    if cal_domains & final_domains or sum(map(len, result.values())) != len(urls):
        raise RuntimeError("domain leakage or split loss detected")
    return result


def split_summary(urls, labels, split_indices: dict[str, np.ndarray]) -> dict:
    y = np.asarray(labels, dtype=np.int8)
    output = {}
    domain_sets = {}
    for name, indices in split_indices.items():
        domains = {registered_domain_group(urls[i]) for i in indices}
        domain_sets[name] = domains
        output[name] = {
            "rows": int(len(indices)), "phishing": int(y[indices].sum()),
            "legitimate": int(len(indices) - y[indices].sum()), "registered_domains": len(domains),
        }
    output["domain_overlap"] = {
        f"{left}_vs_{right}": len(domain_sets[left] & domain_sets[right])
        for i, left in enumerate(split_indices) for right in list(split_indices)[i + 1:]
    }
    return output
