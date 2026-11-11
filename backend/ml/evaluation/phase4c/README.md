# Phase 4C: frozen-model reliability evaluation

This package is isolated evaluation tooling. It never fits a model, changes the saved artifact, imports into FastAPI, makes network requests for target URLs, or changes production thresholds. Its prediction code loads the existing production `.npz` read-only.

## Dataset source and availability

The production trainer fetches UCI dataset 967 (`PhiUSIIL Phishing URL (Website)`) through `ucimlrepo`. The UCI repository lists 235,795 rows (134,850 legitimate and 100,945 phishing), and labels 0 as phishing and 1 as legitimate. The raw CSV is not checked into this repository. On the Phase 4C run in this environment, `fetch_ucirepo(id=967)` failed with `ConnectionError: Error connecting to server`; consequently, row-level duplicate, label-conflict, domain leakage, calibration, and domain-separated metrics could not be measured here.

The upstream source is [UCI dataset 967](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset), DOI `10.1016/j.cose.2023.103545`. UCI reports dataset-level counts, but this environment could not fetch and hash the actual file. Do not treat those upstream counts as a validated snapshot of the artifact's exact training rows.

## Run

From the `backend` directory:

```powershell
python -m ml.evaluation.phase4c.evaluate_model
python -m ml.evaluation.phase4c.evaluate_fixtures
python -m ml.evaluation.phase4c.evaluate_privacy
python -m unittest discover -s tests -p "test_model_evaluation.py" -v
```

If UCI retrieval is unavailable, provide a local UCI-compatible CSV with `URL` and target columns:

```powershell
python -m ml.evaluation.phase4c.evaluate_model --csv C:\data\PhiUSIIL_Phishing_URL_Dataset.csv --label-column label --out ml\evaluation\phase4c\reports
```

The supported source label mapping is UCI `0=phishing`, `1=legitimate`; the evaluator maps these to the production target `1=phishing`. The source CSV SHA-256 and canonical cleaned URL/label hash are recorded in the generated report. Reports contain URL paths with query and fragment removed, plus URL hashes for misclassified rows; raw query strings and credential values are not written.

## Evaluation methodology

- `splits.py` reproduces the trainer's deterministic per-class 80/20 random URL split (`default_rng(42)`) and supplies deterministic registered-domain grouped split helpers using the same bundled `tldextract` suffix snapshot used for domain intelligence.
- The existing artifact's random split is considered reproduced only when the stored historical confusion counts exactly match the reconstructed test subset. If they do not, the report labels it mismatched/unverified.
- For a frozen-artifact domain-separated test, only reconstructed historical test rows whose registered domains are absent from reconstructed model-training domains are candidates. Those domains are split into disjoint calibration and final groups. This is valid only if the reconstructed historical split is confirmed; the report states this limitation.
- Training-reference and held-out partitions have disjoint registrable domains in the grouped split utility. Exact URL duplicates and conflicting labels are audited; first-seen deduplication mirrors the existing trainer and is reported.
- Probability calibration reports Brier score, log loss, equal-width ECE, bins with empty bins represented as null, probability quantiles, and CSV/SVG reliability diagrams. Calibration is evaluation-only and never applied to predictions.
- Classification reports confusion counts, accuracy, precision, recall, F1, specificity, FPR, FNR, ROC-AUC, and trapezoidal PR-AUC. Threshold sweeps are offline. Policy decisions are reported separately from probability-threshold metrics.
- Feature analysis reports the 31 standardized coefficients, per-class distributions, correlation matrix, permutation ROC-AUC drop, and contribution-ranked false positives/negatives. A coefficient is not treated as causal importance.
- Synthetic reserved-host fixtures are diagnostic examples only and are not aggregated into claimed real-world accuracy.
- Privacy analysis uses synthetic secret-like values and compares raw versus sanitized feature vectors and probabilities without recording the URL strings.

## Current run status

See [`reports/phase4c_status.md`](reports/phase4c_status.md) for measurements possible without the raw dataset and the explicit unavailable components. No calibration or domain-separated population performance is claimed from synthetic fixtures or historical metadata.
