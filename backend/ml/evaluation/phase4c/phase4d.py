"""Phase 4D privacy and policy analysis; evaluation-only, no fitting or writes to production."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import numpy as np

BACKEND_ROOT = Path(__file__).resolve().parents[3]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.risk_engine import calculate_security_risk
from app.services.url_privacy import SENSITIVE_QUERY_KEY, sanitize_url_for_analysis
from ml.evaluation.phase4c.data import DatasetUnavailable, deduplicate_first_occurrence, load_csv, map_source_labels
from ml.evaluation.phase4c.features import predict_matrix
from ml.evaluation.phase4c.metrics import classification_metrics, confusion_metrics
from ml.evaluation.phase4c.splits import grouped_two_way_split, registered_domain_group, reproduce_legacy_random_split
from ml.inference.url_features import FEATURE_COLUMNS, extract_url_features
from ml.inference.url_model import MODEL_PATH, url_phishing_model


THRESHOLDS = (0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90, 0.95, 0.99)
DELTA_CUTOFFS = (0.10, 0.25, 0.50)


def _vector(url: str) -> np.ndarray:
    values = extract_url_features(url)
    return np.asarray([values[column] for column in FEATURE_COLUMNS], dtype=np.float64)


def _transformations(raw_url: str, safe_url: str) -> set[str]:
    """Return only transformation labels; never return source URL components."""
    before, after = urlsplit(raw_url), urlsplit(safe_url)
    kinds: set[str] = set()
    if before.username is not None or before.password is not None:
        kinds.add("userinfo_removed")
    if before.fragment:
        kinds.add("fragment_removed")
    if before.path != after.path:
        kinds.add("opaque_path_segment_masked")
    if before.query != after.query:
        raw_items = parse_qsl(before.query, keep_blank_values=True)
        safe_items = parse_qsl(after.query, keep_blank_values=True)
        safe_by_key: dict[str, list[str]] = defaultdict(list)
        for key, value in safe_items:
            safe_by_key[key].append(value)
        for key, value in raw_items:
            candidates = safe_by_key.get(key, [])
            if value not in candidates:
                if SENSITIVE_QUERY_KEY.search(key):
                    kinds.add("sensitive_query_value_masked")
                else:
                    kinds.add("opaque_query_value_masked")
                if candidates:
                    candidates.pop(0)
        if not kinds.intersection({"sensitive_query_value_masked", "opaque_query_value_masked"}):
            kinds.add("query_structure_or_encoding_changed")
    if before.hostname != after.hostname or before.scheme != after.scheme:
        kinds.add("host_or_scheme_normalized")
    if before.netloc != after.netloc and not (before.username is not None or before.password is not None):
        kinds.add("authority_normalized")
    if not kinds:
        kinds.add("other_url_normalization")
    return kinds


def _logit_contributions(matrix: np.ndarray) -> np.ndarray:
    return ((matrix - url_phishing_model.mean) / url_phishing_model.std) * url_phishing_model.weights


def threshold_sweep(labels, probabilities, thresholds=THRESHOLDS) -> list[dict]:
    """Calculate standard classification metrics at each supplied threshold."""
    return [classification_metrics(labels, probabilities, threshold) for threshold in thresholds]


def analyze_privacy_rows(urls, labels) -> dict:
    """Recompute raw-vs-sanitized inference without retaining URL text in output."""
    unique_urls, unique_labels, _ = deduplicate_first_occurrence(urls, map_source_labels(labels))
    records = []
    raw_rows, safe_rows = [], []
    for url, label in zip(unique_urls, unique_labels):
        model_url = url if "://" in url else "https://" + url
        safe = sanitize_url_for_analysis(model_url)
        if safe is None:
            continue
        raw_vector, safe_vector = _vector(model_url), _vector(safe)
        if np.array_equal(raw_vector, safe_vector):
            continue
        raw_rows.append(raw_vector)
        safe_rows.append(safe_vector)
        records.append({"label": int(label), "transformations": _transformations(model_url, safe)})

    if not records:
        return {"affected_rows": 0, "transformation_types": {}, "feature_effects": [], "probability_delta_bands": {}, "sanitized_examples": []}
    raw_matrix, safe_matrix = np.vstack(raw_rows), np.vstack(safe_rows)
    raw_prob = np.round(predict_matrix(raw_matrix, url_phishing_model.weights, url_phishing_model.bias, url_phishing_model.mean, url_phishing_model.std), 6)
    safe_prob = np.round(predict_matrix(safe_matrix, url_phishing_model.weights, url_phishing_model.bias, url_phishing_model.mean, url_phishing_model.std), 6)
    delta = np.abs(safe_prob - raw_prob)
    feature_diff = safe_matrix - raw_matrix
    contribution_diff = _logit_contributions(safe_matrix) - _logit_contributions(raw_matrix)

    transform_counts = Counter()
    combination_counts = Counter()
    for record in records:
        transform_counts.update(record["transformations"])
        combination_counts.update(["+".join(sorted(record["transformations"]))])

    feature_effects = []
    changed_mask = feature_diff != 0
    for column, feature in enumerate(FEATURE_COLUMNS):
        active = changed_mask[:, column]
        logit_delta = contribution_diff[:, column]
        if not active.any():
            continue
        feature_effects.append({
            "feature": feature,
            "rows_changed": int(active.sum()),
            "mean_absolute_logit_contribution_change": float(np.abs(logit_delta).mean()),
            "mean_signed_logit_contribution_change": float(logit_delta.mean()),
            "mean_absolute_feature_value_change": float(np.abs(feature_diff[:, column]).mean()),
            "positive_logit_delta_fraction": float(np.mean(logit_delta > 0)),
        })
    feature_effects.sort(key=lambda item: item["mean_absolute_logit_contribution_change"], reverse=True)

    bands = {}
    for cutoff in DELTA_CUTOFFS:
        selected = delta > cutoff
        changed_features = Counter()
        transform_subset = Counter()
        cases = []
        up = down = 0
        for i in np.flatnonzero(selected):
            changed_features.update(FEATURE_COLUMNS[j] for j in np.flatnonzero(changed_mask[i]))
            transform_subset.update(records[i]["transformations"])
            up += int(safe_prob[i] > raw_prob[i])
            down += int(safe_prob[i] < raw_prob[i])
            changed_indices = np.flatnonzero(changed_mask[i])
            cases.append({
                "case_ref": f"delta_case_{int(i) + 1:05d}",
                "transformations": sorted(records[i]["transformations"]),
                "label": "phishing" if records[i]["label"] else "legitimate",
                "raw_probability": float(raw_prob[i]),
                "sanitized_probability": float(safe_prob[i]),
                "absolute_probability_delta": float(delta[i]),
                "changed_feature_names": [FEATURE_COLUMNS[j] for j in changed_indices],
                "feature_value_deltas": {FEATURE_COLUMNS[j]: float(feature_diff[i, j]) for j in changed_indices},
                "url_content": "omitted",
            })
        bands[f"absolute_delta_gt_{cutoff:.2f}"] = {
            "count": int(selected.sum()),
            "sanitized_probability_increased": up,
            "sanitized_probability_decreased": down,
            "changed_features": dict(changed_features.most_common()),
            "transformation_types": dict(transform_subset.most_common()),
            "all_sanitized_case_details": cases,
        }

    transformation_outcomes = {}
    for name in sorted(transform_counts):
        selected = np.asarray([name in row["transformations"] for row in records], dtype=bool)
        local_delta = delta[selected]
        local_signed = signed = safe_prob[selected] - raw_prob[selected]
        phishing = np.asarray([row["label"] == 1 for row in records], dtype=bool)[selected]
        crossings = {}
        for cutoff in THRESHOLDS:
            crossings[f"{cutoff:.2f}"] = {
                "phishing_raw_positive_sanitized_negative": int(np.count_nonzero(phishing & (raw_prob[selected] >= cutoff) & (safe_prob[selected] < cutoff))),
                "legitimate_raw_negative_sanitized_positive": int(np.count_nonzero(~phishing & (raw_prob[selected] < cutoff) & (safe_prob[selected] >= cutoff))),
            }
        transformation_outcomes[name] = {
            "rows": int(selected.sum()), "phishing_rows": int(phishing.sum()),
            "mean_absolute_probability_delta": float(local_delta.mean()),
            "mean_signed_probability_delta": float(local_signed.mean()),
            "probability_decreased_rows": int(np.count_nonzero(local_signed < 0)),
            "probability_increased_rows": int(np.count_nonzero(local_signed > 0)),
            "threshold_crossings": crossings,
        }

    signal_loss_crossings = {}
    labels_array = np.asarray([row["label"] for row in records], dtype=np.int8)
    for cutoff in THRESHOLDS:
        mask = labels_array == 1
        signal_loss_crossings[f"{cutoff:.2f}"] = {
            "phishing_rows_raw_at_or_above_sanitized_below": int(np.count_nonzero(mask & (raw_prob >= cutoff) & (safe_prob < cutoff))),
            "phishing_rows_raw_below_sanitized_at_or_above": int(np.count_nonzero(mask & (raw_prob < cutoff) & (safe_prob >= cutoff))),
        }

    # A few aggregate examples communicate effect without disclosing a URL,
    # hostname, query key/value, fragment, or row-level URL hash.
    example_indices = np.argsort(-delta)[:12]
    examples = []
    for i in example_indices:
        if delta[i] == 0:
            continue
        changed = np.flatnonzero(changed_mask[i])
        examples.append({
            "example": f"sanitized_case_{len(examples) + 1:02d}",
            "transformations": sorted(records[i]["transformations"]),
            "sensitive_url_content": "omitted",
            "label": "phishing" if records[i]["label"] else "legitimate",
            "raw_probability": float(raw_prob[i]),
            "sanitized_probability": float(safe_prob[i]),
            "absolute_probability_delta": float(delta[i]),
            "changed_feature_names": [FEATURE_COLUMNS[j] for j in changed],
            "feature_value_deltas": {FEATURE_COLUMNS[j]: float(feature_diff[i, j]) for j in changed},
        })

    signed_delta = safe_prob - raw_prob
    return {
        "affected_rows": len(records),
        "privacy_sensitive_source_values_written": False,
        "transformation_type_counts_nonexclusive": dict(transform_counts.most_common()),
        "common_transformation_combinations": [{"combination": key, "rows": count} for key, count in combination_counts.most_common(15)],
        "transformation_outcomes_nonexclusive": transformation_outcomes,
        "probability_delta_summary": {
            "mean_absolute_delta": float(delta.mean()), "median_absolute_delta": float(np.median(delta)),
            "max_absolute_delta": float(delta.max()), "mean_signed_delta_sanitized_minus_raw": float(signed_delta.mean()),
            "probability_increased_rows": int(np.count_nonzero(signed_delta > 0)),
            "probability_decreased_rows": int(np.count_nonzero(signed_delta < 0)),
        },
        "probability_delta_bands": bands,
        "phishing_signal_threshold_crossings_on_affected_rows": signal_loss_crossings,
        "feature_effects_ranked_by_absolute_logit_contribution_change": feature_effects,
        "sanitized_examples": examples,
        "interpretation": "Feature contribution changes are exact linear-logit component differences. Their sum equals the logit change; probability changes are nonlinear and cannot be uniquely apportioned to features.",
    }


def _prepare_final_partition(urls, labels):
    unique_urls, unique_y, _ = deduplicate_first_occurrence(urls, map_source_labels(labels))
    model_urls, all_y, raw_vectors, safe_urls, safe_vectors, requestable_positions = [], [], [], [], [], []
    for position, (url, label) in enumerate(zip(unique_urls, unique_y)):
        model_url = url if "://" in url else "https://" + url
        model_urls.append(model_url)
        all_y.append(int(label))
        raw_vectors.append(_vector(model_url))
        safe_url = sanitize_url_for_analysis(model_url)
        if safe_url is not None:
            requestable_positions.append(position)
            safe_urls.append(safe_url)
            safe_vectors.append(_vector(safe_url))
    all_y = np.asarray(all_y, dtype=np.int8)
    train_indices, test_indices = reproduce_legacy_random_split(all_y, test_size=0.2, seed=42)
    train_domains = {registered_domain_group(model_urls[i]) for i in train_indices}
    test_domains = {registered_domain_group(model_urls[i]) for i in test_indices}
    heldout_domains = test_domains - train_domains
    raw_to_safe = {raw_position: safe_position for safe_position, raw_position in enumerate(requestable_positions)}
    candidate_raw_positions = [i for i in test_indices if registered_domain_group(model_urls[i]) in heldout_domains and i in raw_to_safe]
    candidate_urls = [safe_urls[raw_to_safe[i]] for i in candidate_raw_positions]
    candidate_y = all_y[candidate_raw_positions]
    grouped = grouped_two_way_split(candidate_urls, candidate_y, ratios=(0.5, 0.5), seed=42)
    final_candidate_offsets = grouped["final"]
    final_positions = np.asarray(candidate_raw_positions, dtype=np.int64)[final_candidate_offsets]
    final_urls = [safe_urls[raw_to_safe[i]] for i in final_positions]
    final_y = all_y[final_positions]
    final_matrix = np.vstack([safe_vectors[raw_to_safe[i]] for i in final_positions])
    final_prob = np.round(predict_matrix(final_matrix, url_phishing_model.weights, url_phishing_model.bias, url_phishing_model.mean, url_phishing_model.std), 6)
    return final_urls, final_y, final_matrix, final_prob, train_domains, {registered_domain_group(u) for u in final_urls}


def analyze_thresholds(urls, labels) -> dict:
    final_urls, y, matrix, probabilities, train_domains, final_domains = _prepare_final_partition(urls, labels)
    thresholds = threshold_sweep(y, probabilities)
    risk_decisions = []
    for url, label, probability, vector in zip(final_urls, y, probabilities, matrix):
        feature_values = dict(zip(FEATURE_COLUMNS, vector.tolist()))
        risk = calculate_security_risk(
            {"phishing_probability": float(probability), "features": feature_values},
            {"domain_age_risk": "UNKNOWN", "domain_age_days": None},
        )
        backend_block = not bool(risk["allowed"])
        extension_block = bool(risk["risk_level"] == "HIGH" and probability >= 0.95 and risk["risk_points"] >= 6)
        risk_decisions.append((int(label), float(probability), int(risk["risk_points"]), str(risk["risk_level"]), backend_block, extension_block))
    truth = np.asarray([item[0] for item in risk_decisions], dtype=np.int8)
    backend = np.asarray([item[4] for item in risk_decisions], dtype=bool)
    extension = np.asarray([item[5] for item in risk_decisions], dtype=bool)
    backend_policy = confusion_metrics(truth, backend)
    extension_policy = confusion_metrics(truth, extension)
    point_counts = Counter(item[2] for item in risk_decisions)
    level_counts = Counter(item[3] for item in risk_decisions)
    return {
        "partition": {
            "name": "Phase 4C reconstructed domain-separated final partition",
            "rows": int(len(y)), "phishing": int(y.sum()), "legitimate": int(len(y) - y.sum()),
            "phishing_prevalence": float(y.mean()), "registered_domains": len(final_domains),
            "overlap_with_reconstructed_training_domains": len(train_domains & final_domains),
            "model_artifact": str(MODEL_PATH.relative_to(BACKEND_ROOT)),
        },
        "probability_thresholds": thresholds,
        "backend_risk_policy": {
            "decision_rule": "blocked when production calculate_security_risk returns allowed=false; RDAP held UNKNOWN",
            "metrics": confusion_metrics(truth, backend),
        },
        "extension_confirmed_block_policy": {
            "decision_rule": "risk_level HIGH AND phishing_probability >= 0.95 AND risk_points >= 6",
            "metrics": confusion_metrics(truth, extension),
        },
        "risk_decision_distribution": {"risk_levels": dict(level_counts), "risk_points": dict(sorted(point_counts.items()))},
        "tradeoff_notes": [
            "Lower probability thresholds identify more phishing examples but also flag more legitimate examples for warning or review.",
            "Higher thresholds reduce false positives in this sample while increasing missed phishing URLs.",
            "Risk-policy automatic blocking is a separate rule-based decision and must not be conflated with a probability threshold.",
        ],
        "candidate_operating_ranges_for_review_only": {
            "warning_or_caution": "Evaluate 0.30-0.50 for non-blocking user warnings; sample false-positive burden may be high.",
            "manual_review": "Evaluate 0.60-0.90 for analyst/user review workflows with context and allow/deny evidence.",
            "automatic_blocking": "0.95-0.99 are candidate study points only; require independent, temporally representative validation and operational safeguards before any policy decision.",
            "production_thresholds_changed": False,
            "recommendation": "No production threshold change is recommended from this related-source, single-dataset evaluation.",
        },
    }


def sanitized_error_examples(threshold_report: dict) -> dict:
    """Build report-safe policy examples from aggregate numbers only."""
    examples = []
    for row in threshold_report["probability_thresholds"]:
        examples.append({
            "threshold": row["threshold"],
            "false_positive_count": row["fp"], "false_negative_count": row["fn"],
            "false_positive_rate": row["false_positive_rate"], "false_negative_rate": row["false_negative_rate"],
            "url_examples": "omitted; no raw or sanitized URL identifiers are emitted",
        })
    return {
        "dataset_url_content_included": False,
        "examples": examples,
        "policy_error_counts": {
            "backend_risk_policy": {k: threshold_report["backend_risk_policy"]["metrics"][k] for k in ("tp", "tn", "fp", "fn")},
            "extension_confirmed_block_policy": {k: threshold_report["extension_confirmed_block_policy"]["metrics"][k] for k in ("tp", "tn", "fp", "fn")},
        },
    }


def run(csv_path: str | Path, label_column: str | None, output_dir: str | Path):
    urls, labels, source_info = load_csv(csv_path, label_column)
    privacy = analyze_privacy_rows(urls, labels)
    thresholds = analyze_thresholds(urls, labels)
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    privacy_output = {
        "phase": "4D evaluation-only; production behavior unchanged",
        "dataset_sha256": source_info.get("sha256"),
        "dataset_source_version": source_info.get("source_version"),
        "analysis_scope": "deduplicated requestable CSV rows; frozen model predictions rounded to production precision",
        **privacy,
    }
    threshold_output = {
        "phase": "4D evaluation-only; production behavior unchanged",
        "dataset_sha256": source_info.get("sha256"),
        "dataset_source_version": source_info.get("source_version"),
        **thresholds,
    }
    (out / "privacy_impact.json").write_text(json.dumps(privacy_output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "threshold_analysis.json").write_text(json.dumps(threshold_output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "sanitized_error_examples.json").write_text(json.dumps(sanitized_error_examples(thresholds), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return privacy_output, threshold_output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", default=str(BACKEND_ROOT / "ml" / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"))
    parser.add_argument("--label-column", default="label")
    parser.add_argument("--out", default=str(BACKEND_ROOT / "ml" / "evaluation" / "phase4c" / "reports" / "phase4d"))
    args = parser.parse_args()
    run(args.csv, args.label_column, args.out)
    print(json.dumps({"status": "complete", "reports": str(Path(args.out).resolve())}, indent=2))


if __name__ == "__main__":
    main()
