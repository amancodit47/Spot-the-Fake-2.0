# Model Evaluation Report (`Spot the Fake 2.0`)

All metrics below were directly measured by running `python backend/ml/evaluation/evaluate_gaai_mmis.py` against the checked-in fixtures and deterministic synthetic datasets. **No accuracy claims are fabricated or extrapolated to live production traffic.**

## Measured Results

| Model / Pipeline | Samples | Precision | Recall | F1-Score | ROC-AUC | FPR | FNR | Avg Latency (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| URL Phishing Model (`synthetic_urls.json`) | 12 | 0.4545 | 1.0000 | 0.6250 | 1.0000 | 0.8571 | 0.0000 | 2.1937 |
| Email/SMS NLP (`tfidf-logreg-v1`, 33% holdout) | 14 | 0.8333 | 0.7143 | 0.7692 | 0.8980 | 0.1429 | 0.2857 | 0.0845 |
| Transaction Anomaly Ensemble (`IF + RF`, 25% holdout) | 300 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0800 |
| Transaction `RandomForest` only | 300 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0800 |
| Transaction `IsolationForest` only | 300 | 0.8750 | 1.0000 | 0.9333 | 1.0000 | 0.0233 | 0.0000 | 0.0800 |
| Multimodal Risk Engine v2 (scenario pair) | 2 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 1073.5244 |

## Confusion Matrices

- **URL Phishing Model** (`threshold=0.50`): `TN=1, FP=6, FN=0, TP=5`
- **Email/SMS NLP Classifier** (`threshold=0.55`): `TN=6, FP=1, FN=2, TP=5`
- **Transaction Ensemble** (`threshold=0.55`): `TN=258, FP=0, FN=0, TP=42`
- **IsolationForest Only** (`threshold=0.55`): `TN=252, FP=6, FN=0, TP=42`

## Dataset & Evaluation Limitations

1. **URL Model**: Evaluated on the 12 synthetic `.example` fixtures (`backend/ml/evaluation/phase4c/fixtures/synthetic_urls.json`). At the raw `0.50` probability threshold without Risk Engine heuristics, benign path/search URLs trigger false positives (`FPR=0.8571`), which is why production `/api/v1/precheck` and Risk Engine v2 combine the ML model with `search_url_policy`, HTTPS, and RDAP domain intelligence.
2. **Email/SMS NLP Model**: Evaluated on a small 40-message curated corpus (14-sample stratified test split). Production deployment should fine-tune on larger licensed phishing corpora (e.g., Enron/Nazario/SMS Spam Collection).
3. **Transaction Anomaly Models**: Trained and evaluated on a deterministic 1,200-sample synthetic PaySim-style generator (`generate_synthetic_transactions`). Perfect holdout metrics reflect synthetic class separability and will be lower on noisy real-world banking feeds.
4. **Multimodal Scenario Check**: Covers a 2-scenario smoke verification (1 correlated banking phishing payload, 1 benign payload) and includes RDAP network lookup latency when `check_threat_intel=False` still performs domain RDAP lookup.

## Reproducing Evaluation

```bash
python backend/ml/evaluation/evaluate_gaai_mmis.py
```
