"""Evaluate the frozen production artifact; no fitting or artifact writes occur."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import numpy as np

BACKEND_ROOT = Path(__file__).resolve().parents[3]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.risk_engine import calculate_security_risk
from app.services.url_privacy import sanitize_url_for_analysis
from ml.inference.url_features import FEATURE_COLUMNS, extract_url_features
from ml.inference.url_model import MODEL_PATH, url_phishing_model
from ml.evaluation.phase4c.data import DatasetUnavailable, deduplicate_first_occurrence, fetch_uci_dataset, inspect_rows, load_csv, map_source_labels
from ml.evaluation.phase4c.features import feature_correlation, feature_distribution_by_class, per_example_contributions, permutation_roc_auc_drop, predict_matrix, standardized_coefficient_ranking
from ml.evaluation.phase4c.metrics import calibration_metrics, classification_metrics, confusion_metrics, legacy_roc_auc_without_tie_averaging
from ml.evaluation.phase4c.splits import grouped_two_way_split, registered_domain_group, reproduce_legacy_random_split


def _vector(url: str) -> np.ndarray:
    values = extract_url_features(url)
    return np.asarray([values[column] for column in FEATURE_COLUMNS], dtype=np.float64)


def _risk_decision(url: str, probability: float, vector: np.ndarray) -> dict:
    feature_values = dict(zip(FEATURE_COLUMNS, vector.tolist()))
    result = calculate_security_risk(
        {"phishing_probability": float(probability), "features": feature_values},
        {"domain_age_risk": "UNKNOWN", "domain_age_days": None},
    )
    return {
        "risk_points": result["risk_points"], "risk_level": result["risk_level"], "allowed": result["allowed"],
        "confirmed_extension_block": bool(result["risk_level"] == "HIGH" and probability >= 0.95 and result["risk_points"] >= 6),
        "reasons": result["reasons"],
    }


def _safe_report_url(value: str) -> str:
    try:
        parsed = urlsplit(value if "://" in value else "https://" + value)
        safe = sanitize_url_for_analysis(value if "://" in value else "https://" + value)
        if not safe:
            return "[invalid URL omitted]"
        clean = urlsplit(safe)
        return urlunsplit((clean.scheme, clean.netloc, clean.path, "", ""))
    except Exception:
        return "[invalid URL omitted]"


def _historical_metadata() -> dict:
    metadata_path = MODEL_PATH.with_name("metadata.json")
    try:
        return json.loads(metadata_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def evaluate(urls, labels, source_info: dict) -> dict:
    raw_urls = [str(value).strip() for value in urls]
    y_raw = map_source_labels(labels)
    raw_audit = inspect_rows(raw_urls, y_raw)
    unique_urls, unique_y, source_indices = deduplicate_first_occurrence(raw_urls, y_raw)

    # Mirror training order: extract unsanitized features and skip only rows whose
    # production extractor raises. Privacy-sanitized requestable rows are retained
    # in parallel for actual API-style scoring.
    train_urls, train_y, train_source_rows, raw_matrix = [], [], [], []
    invalid_training_rows = []
    for url, label, source_index in zip(unique_urls, unique_y, source_indices):
        try:
            raw_matrix.append(_vector(url))
            train_urls.append(url)
            train_y.append(int(label))
            train_source_rows.append(int(source_index))
        except Exception:
            invalid_training_rows.append(int(source_index))

    if not train_urls:
        raise DatasetUnavailable("No valid URL rows remained after applying the production feature extractor.")
    train_y = np.asarray(train_y, dtype=np.int8)
    raw_matrix = np.vstack(raw_matrix)
    legacy_train, legacy_test = reproduce_legacy_random_split(train_y, test_size=0.2, seed=42)

    raw_probs = predict_matrix(raw_matrix, url_phishing_model.weights, url_phishing_model.bias, url_phishing_model.mean, url_phishing_model.std)
    historical_metrics = _historical_metadata().get("metrics", {})
    legacy_test_metrics = classification_metrics(train_y[legacy_test], raw_probs[legacy_test], threshold=0.5)
    stored_confusion = {key: historical_metrics.get(key) for key in ("tp", "tn", "fp", "fn")}
    reproduced_confusion = {key: legacy_test_metrics[key] for key in stored_confusion}
    split_reproduction_matches = stored_confusion == reproduced_confusion
    legacy_trainer_auc = legacy_roc_auc_without_tie_averaging(train_y[legacy_test], raw_probs[legacy_test])
    metadata_auc = historical_metrics.get("roc_auc")

    # Current production requests pass through privacy sanitization. Keep the same
    # first-seen row order but omit URLs that FastAPI would reject as non-HTTP(S).
    safe_urls, safe_y, safe_vectors, source_positions = [], [], [], []
    sanitation_changed_rows = 0
    sanitation_feature_changed_rows = 0
    raw_by_position = {i: raw_matrix[i] for i in range(len(train_urls))}
    for position, url in enumerate(train_urls):
        safe = sanitize_url_for_analysis(url if "://" in url else "https://" + url)
        if safe is None:
            continue
        safe_vector = _vector(safe)
        if safe != url:
            sanitation_changed_rows += 1
        if not np.array_equal(safe_vector, raw_by_position[position]):
            sanitation_feature_changed_rows += 1
        safe_urls.append(safe)
        safe_y.append(int(train_y[position]))
        safe_vectors.append(safe_vector)
        source_positions.append(position)
    safe_y = np.asarray(safe_y, dtype=np.int8)
    safe_vectors = np.vstack(safe_vectors) if safe_vectors else np.empty((0, len(FEATURE_COLUMNS)))
    safe_probs = np.round(predict_matrix(safe_vectors, url_phishing_model.weights, url_phishing_model.bias, url_phishing_model.mean, url_phishing_model.std), 6) if len(safe_vectors) else np.asarray([])
    position_to_safe = {position: i for i, position in enumerate(source_positions)}

    # Reconstruct domains represented in the production model's historical train
    # rows. Only historical random-test domains entirely absent from that set can
    # qualify for an unseen-domain calibration/final evaluation.
    train_domains = {registered_domain_group(train_urls[i]) for i in legacy_train}
    test_domains = {registered_domain_group(train_urls[i]) for i in legacy_test}
    heldout_only_domains = test_domains - train_domains
    candidate_indices = [
        position_to_safe[i] for i in legacy_test
        if i in position_to_safe and registered_domain_group(train_urls[i]) in heldout_only_domains
    ]
    candidate_urls = [safe_urls[i] for i in candidate_indices]
    candidate_y = safe_y[candidate_indices] if candidate_indices else np.asarray([], dtype=np.int8)
    candidate_groups = grouped_two_way_split(candidate_urls, candidate_y, ratios=(0.5, 0.5), seed=42) if candidate_urls else {"calibration": np.asarray([], dtype=int), "final": np.asarray([], dtype=int)}
    candidate_domain_set = {registered_domain_group(url) for url in candidate_urls}
    calibration_domain_set = {registered_domain_group(candidate_urls[i]) for i in candidate_groups["calibration"]}
    final_domain_set = {registered_domain_group(candidate_urls[i]) for i in candidate_groups["final"]}

    def make_subset(indices):
        indices = np.asarray(indices, dtype=np.int64)
        if not len(indices):
            return {"n": 0, "metrics": None, "calibration": None, "thresholds": []}
        probs, labels = safe_probs[indices], safe_y[indices]
        return {
            "n": len(indices), "class_counts": {"phishing": int(labels.sum()), "legitimate": int(len(labels) - labels.sum())},
            "calibration": calibration_metrics(labels, probs),
            "thresholds": [classification_metrics(labels, probs, t) for t in (0.5, 0.7, 0.9, 0.95)],
        }

    calibration_indices = candidate_indices and [candidate_indices[i] for i in candidate_groups["calibration"]]
    final_indices = candidate_indices and [candidate_indices[i] for i in candidate_groups["final"]]
    calibration_result = make_subset(calibration_indices or [])
    final_result = make_subset(final_indices or [])

    def policy_subset(indices):
        if not len(indices):
            return {"n": 0, "backend_block_policy": None, "extension_confirmed_block": None, "false_positives": [], "false_negatives": []}
        labels, probs = safe_y[indices], safe_probs[indices]
        decisions = [_risk_decision(safe_urls[i], probs[offset], safe_vectors[i]) for offset, i in enumerate(indices)]
        backend_blocked = np.asarray([not item["allowed"] for item in decisions], dtype=bool)
        extension_blocked = np.asarray([item["confirmed_extension_block"] for item in decisions], dtype=bool)
        actual = labels == 1
        output = {
            "n": len(indices),
            "backend_block_policy": confusion_metrics(actual.astype(int), backend_blocked),
            "extension_confirmed_block": confusion_metrics(actual.astype(int), extension_blocked),
        }
        for kind, mask in (("false_positives", backend_blocked & ~actual), ("false_negatives", ~backend_blocked & actual)):
            cases = []
            for offset in np.flatnonzero(mask)[:100]:
                i = indices[offset]
                contributions = per_example_contributions(dict(zip(FEATURE_COLUMNS, safe_vectors[i])), url_phishing_model.mean, url_phishing_model.std, url_phishing_model.weights, url_phishing_model.bias)
                cases.append({
                    "url_display": _safe_report_url(safe_urls[i]), "url_sha256": hashlib.sha256(safe_urls[i].encode()).hexdigest(),
                    "expected_class": "phishing" if actual[offset] else "legitimate", "probability": float(probs[offset]),
                    **decisions[offset], "top_feature_contributions": contributions["top_contributions"][:5],
                })
            output[kind] = cases
        return output

    def threshold_error_analysis(indices, threshold=0.5):
        if not len(indices):
            return {"threshold": threshold, "n": 0, "false_positives": {"count": 0, "examples": [], "contribution_summary": []}, "false_negatives": {"count": 0, "examples": [], "contribution_summary": []}}
        labels, probs = safe_y[indices], safe_probs[indices]
        predicted, actual = probs >= threshold, labels == 1
        output = {"threshold": float(threshold), "n": int(len(indices))}
        for name, mask in (("false_positives", predicted & ~actual), ("false_negatives", ~predicted & actual)):
            locations = np.flatnonzero(mask)
            contributions_by_feature = {feature: [] for feature in FEATURE_COLUMNS}
            examples = []
            for local_index in locations:
                i = int(indices[local_index])
                attribution = per_example_contributions(
                    dict(zip(FEATURE_COLUMNS, safe_vectors[i])), url_phishing_model.mean,
                    url_phishing_model.std, url_phishing_model.weights, url_phishing_model.bias,
                    limit=len(FEATURE_COLUMNS),
                )
                for item in attribution["top_contributions"]:
                    contributions_by_feature[item["feature"]].append(item["contribution"])
                if len(examples) < 100:
                    examples.append({
                        "url_display": _safe_report_url(safe_urls[i]),
                        "url_sha256": hashlib.sha256(safe_urls[i].encode()).hexdigest(),
                        "expected_class": "phishing" if actual[local_index] else "legitimate",
                        "probability": float(probs[local_index]),
                        "top_feature_contributions": attribution["top_contributions"][:8],
                    })
            summary = []
            for feature, values in contributions_by_feature.items():
                if values:
                    array = np.asarray(values, dtype=np.float64)
                    summary.append({
                        "feature": feature,
                        "mean_signed_contribution": float(array.mean()),
                        "mean_absolute_contribution": float(np.abs(array).mean()),
                        "positive_fraction": float(np.mean(array > 0)),
                    })
            summary.sort(key=lambda row: row["mean_absolute_contribution"], reverse=True)
            output[name] = {"count": int(len(locations)), "examples_limit": 100, "examples": examples, "contribution_summary": summary}
        return output

    final_indices_array = np.asarray(final_indices or [], dtype=np.int64)
    final_policy = policy_subset(final_indices_array)
    final_model_errors = threshold_error_analysis(final_indices_array, 0.5)
    domain_overlap = len(train_domains & test_domains)
    test_rows_with_seen_domain = sum(registered_domain_group(train_urls[i]) in train_domains for i in legacy_test)
    training_source_positions = np.asarray(train_source_rows, dtype=np.int64)
    canonical_hash = hashlib.sha256("\n".join(f"{u}\t{int(label)}" for u, label in zip(train_urls, train_y)).encode()).hexdigest()
    raw_api_probs = np.round(raw_probs[source_positions], 6) if len(source_positions) else np.asarray([])
    privacy_deltas = np.abs(raw_api_probs - safe_probs)
    privacy_examples = []
    for safe_index in np.argsort(-privacy_deltas)[:20] if len(privacy_deltas) else []:
        delta = float(privacy_deltas[safe_index])
        if delta == 0:
            continue
        source_position = source_positions[safe_index]
        changed = [FEATURE_COLUMNS[i] for i in range(len(FEATURE_COLUMNS)) if raw_matrix[source_position, i] != safe_vectors[safe_index, i]]
        privacy_examples.append({
            "sanitized_url_display": _safe_report_url(safe_urls[safe_index]),
            "sanitized_url_sha256": hashlib.sha256(safe_urls[safe_index].encode()).hexdigest(),
            "original_probability": float(raw_api_probs[safe_index]),
            "sanitized_probability": float(safe_probs[safe_index]),
            "absolute_probability_delta": delta,
            "changed_features": changed,
        })

    report = {
        "phase": "4C evaluation-only; production artifact unchanged",
        "model_artifact": str(MODEL_PATH.relative_to(BACKEND_ROOT)),
        "dataset": {**source_info, "canonical_clean_rows_sha256": canonical_hash, "rows_before_dedup": raw_audit["rows"], "rows_after_dedup_and_extraction": len(train_urls), "diagnostics": raw_audit, "feature_extraction_failures": len(invalid_training_rows)},
        "historical_metadata_metrics": historical_metrics,
        "historical_metric_reproduction": {
            "status": "matched" if split_reproduction_matches else "mismatch_or_unverified",
            "confusion_stored": stored_confusion, "confusion_recomputed": reproduced_confusion,
            "raw_url_test_metrics": legacy_test_metrics, "metadata_roc_auc": metadata_auc,
            "tie_averaged_roc_auc": legacy_test_metrics["roc_auc"],
            "trainer_legacy_roc_auc_without_tie_averaging": legacy_trainer_auc,
            "trainer_legacy_roc_auc_match": bool(metadata_auc is not None and legacy_trainer_auc is not None and abs(metadata_auc - legacy_trainer_auc) < 1e-12),
        },
        "legacy_random_split": {
            "train_rows": len(legacy_train), "test_rows": len(legacy_test),
            "train_phishing": int(train_y[legacy_train].sum()), "train_legitimate": int(len(legacy_train) - train_y[legacy_train].sum()),
            "test_phishing": int(train_y[legacy_test].sum()), "test_legitimate": int(len(legacy_test) - train_y[legacy_test].sum()),
            "train_domains": len(train_domains), "test_domains": len(test_domains),
            "domain_overlap_count": domain_overlap, "test_rows_with_domain_seen_in_train": test_rows_with_seen_domain,
            "test_domains_entirely_unseen_in_train": len(heldout_only_domains),
        },
        "domain_separated_partitions": {
            "unseen_candidate_rows": len(candidate_indices), "unseen_candidate_domains": len(candidate_domain_set),
            "calibration_rows": len(candidate_groups["calibration"]), "calibration_domains": len(calibration_domain_set),
            "final_rows": len(candidate_groups["final"]), "final_domains": len(final_domain_set),
            "calibration_final_domain_overlap": len(calibration_domain_set & final_domain_set),
            "calibration_train_domain_overlap": len(calibration_domain_set & train_domains),
            "final_train_domain_overlap": len(final_domain_set & train_domains),
            "calibration_phishing_prevalence": float(candidate_y[candidate_groups["calibration"]].mean()) if len(candidate_groups["calibration"]) else None,
            "final_phishing_prevalence": float(candidate_y[candidate_groups["final"]].mean()) if len(candidate_groups["final"]) else None,
        },
        "privacy_impact": {
            "requestable_rows": len(safe_urls), "sanitized_url_changed_count": sanitation_changed_rows,
            "feature_vector_changed_count": sanitation_feature_changed_rows,
            "probability_changed_count": int(np.count_nonzero(privacy_deltas)),
            "probability_absolute_delta": {
                "max": float(np.max(privacy_deltas)) if len(privacy_deltas) else None,
                "mean": float(np.mean(privacy_deltas)) if len(privacy_deltas) else None,
                "p95": float(np.quantile(privacy_deltas, 0.95)) if len(privacy_deltas) else None,
                "p99": float(np.quantile(privacy_deltas, 0.99)) if len(privacy_deltas) else None,
                "p99_9": float(np.quantile(privacy_deltas, 0.999)) if len(privacy_deltas) else None,
                "mean_among_changed": float(privacy_deltas[privacy_deltas != 0].mean()) if np.any(privacy_deltas != 0) else None,
            },
            "largest_probability_change_examples": privacy_examples,
        },
        "probability_calibration": {"calibration_partition": calibration_result, "final_partition": final_result, "calibration_was_applied": False},
        "production_risk_policy_on_unseen_domain_final": final_policy,
        "frozen_model_threshold_0_5_errors_on_unseen_domain_final": final_model_errors,
        "feature_analysis": {
            "standardized_coefficients": standardized_coefficient_ranking(url_phishing_model.weights),
            "final_feature_distribution_by_class": feature_distribution_by_class(safe_vectors[final_indices_array], safe_y[final_indices_array]) if len(final_indices_array) else None,
            "final_feature_correlation": feature_correlation(safe_vectors[final_indices_array]) if len(final_indices_array) >= 2 else None,
            "final_permutation_roc_auc_drop": permutation_roc_auc_drop(safe_vectors[final_indices_array], safe_y[final_indices_array], url_phishing_model.weights, url_phishing_model.bias, url_phishing_model.mean, url_phishing_model.std) if len(final_indices_array) else [],
        },
        "limitations": [
            "The frozen model's original data version and saved train/test row membership are not embedded in its artifact; reconstructed membership is considered verified only if historical confusion counts match.",
            "Rows from a domain shared between reconstructed train and test are excluded from grouped calibration/final partitions.",
            "Domain-separated scores are only defensible if reconstructed membership matches the artifact's historical split.",
            "RDAP is held UNKNOWN for reproducible offline risk-policy evaluation; no external RDAP requests are made by this script.",
        ],
    }
    return report


def _write_calibration_artifacts(out_dir: Path, name: str, result: dict):
    calibration = result.get("calibration")
    if not calibration:
        return
    rows = calibration["bins"]
    with (out_dir / f"{name}_reliability.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=("bin", "lower", "upper", "count", "mean_predicted", "observed_phishing_rate"))
        writer.writeheader()
        writer.writerows(rows)
    # Standalone SVG avoids adding plotting dependencies.
    width, height, pad = 480, 420, 52
    points = []
    for row in rows:
        if row["count"]:
            x = pad + row["mean_predicted"] * (width - 2 * pad)
            y = height - pad - row["observed_phishing_rate"] * (height - 2 * pad)
            points.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="4" fill="#2463a6"/>')
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">', '<rect width="100%" height="100%" fill="white"/>']
    svg.append(f'<line x1="{pad}" y1="{height-pad}" x2="{width-pad}" y2="{pad}" stroke="#aab5c2" stroke-dasharray="5 4"/>')
    svg.append(f'<line x1="{pad}" y1="{pad}" x2="{pad}" y2="{height-pad}" stroke="#526275"/><line x1="{pad}" y1="{height-pad}" x2="{width-pad}" y2="{height-pad}" stroke="#526275"/>')
    svg.extend(points)
    svg.append(f'<text x="{width/2}" y="{height-10}" text-anchor="middle" font-family="sans-serif" font-size="13">Mean predicted phishing probability</text>')
    svg.append(f'<text x="16" y="{height/2}" transform="rotate(-90 16 {height/2})" text-anchor="middle" font-family="sans-serif" font-size="13">Observed phishing rate</text></svg>')
    (out_dir / f"{name}_reliability.svg").write_text("".join(svg), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", help="Locally available UCI-compatible CSV. Must include URL and a binary target column.")
    parser.add_argument("--label-column", help="Target column name for --csv (UCI labels: 0 phishing, 1 legitimate).")
    parser.add_argument("--out", default=str(Path(__file__).resolve().parent / "reports"), help="Isolated output directory (default: this evaluation package's reports/).")
    args = parser.parse_args()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        urls, raw_labels, source = load_csv(args.csv, args.label_column) if args.csv else fetch_uci_dataset()
        report = evaluate(urls, raw_labels, source)
        for key, split in (("calibration", report["probability_calibration"]["calibration_partition"]), ("final", report["probability_calibration"]["final_partition"])):
            _write_calibration_artifacts(out_dir, key, split)
    except DatasetUnavailable as exc:
        report = {
            "phase": "4C evaluation-only; production artifact unchanged",
            "dataset_access": {"status": "unavailable", "error": str(exc)},
            "historical_metadata_metrics": _historical_metadata().get("metrics", {}),
            "new_labeled_dataset_metrics": None,
            "calibration": None,
            "domain_separated_evaluation": None,
            "limitations": ["No raw labeled dataset was available; no fresh real-world calibration or domain-separated performance figures are claimed."],
        }
    report = json.loads(json.dumps(report, allow_nan=False, default=lambda value: value.item() if hasattr(value, "item") else str(value)))
    output = out_dir / "model_evaluation.json"
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(output), "dataset_access": report.get("dataset_access", {"status": "loaded"}), "historical_metric_reproduction": report.get("historical_metric_reproduction")}, indent=2))
    if report.get("dataset_access", {}).get("status") == "unavailable":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
