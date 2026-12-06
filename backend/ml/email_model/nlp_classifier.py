"""Trained scikit-learn TF-IDF + LogisticRegression classifier for email, SMS, and web social-engineering text."""

from __future__ import annotations

import threading
import time
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

# Curated synthetic/public-pattern training corpus (phishing/scam=1, benign=0).
_TRAINING_CORPUS: list[tuple[str, int]] = [
    # Banking & credential phishing (1)
    ("Urgent security alert: your bank account has been suspended due to unusual login activity. Verify your identity immediately.", 1),
    ("Dear customer, your SBI netbanking KYC has expired. Click here to update PAN and avoid account block within 24 hours.", 1),
    ("PayPal notice: unauthorized payment of $489.00 detected. Log in now to cancel transaction or confirm your password.", 1),
    ("HDFC Bank alert: your debit card is temporarily locked. Complete urgent KYC verification on our secure portal.", 1),
    ("Wells Fargo online banking: suspicious sign-in from unknown device. Confirm your credentials and SSN immediately.", 1),
    ("Chase fraud prevention: your checking account will be closed unless you verify your ATM PIN and passcode today.", 1),
    ("Microsoft 365 password expired today. Sign in immediately at the link below to keep your corporate mailbox active.", 1),
    ("Action required: confirm your Citibank credit card CVV and expiry date to prevent permanent suspension.", 1),
    ("ICICI Bank: update your mobile banking MPIN via this verification link immediately.", 1),
    ("Apple ID locked for security reasons. Verify billing details and password to restore access.", 1),
    ("Urgent tax refund pending: enter your bank routing number and online login to claim $1,240.", 1),
    ("Security warning: multiple failed logins detected. Reset your corporate SSO password now via external portal.", 1),
    # UPI & payment scams (1)
    ("Congratulations! You won Rs 4,999 cashback on Google Pay. Enter your UPI PIN to receive money into your account.", 1),
    ("Scan this QR code and approve the collect request of Rs 2,500 to receive your marketplace refund.", 1),
    ("Paytm KYC pending: your wallet will be deactivated tonight. Call support or tap bit.ly link to verify.", 1),
    ("PhonePe reward claimed: approve payment request in your UPI app and enter MPIN to credit Rs 1,999.", 1),
    ("Your electricity bill is unpaid and power will be disconnected tonight. Pay immediately via this UPI link.", 1),
    ("Share the 6-digit OTP sent to your mobile to cancel an unauthorized Rs 15,000 debit.", 1),
    ("FedEx package held at customs. Pay small clearance fee of $2.99 with your card details to release delivery.", 1),
    ("Bank executive calling: read back the verification code to reverse fraudulent IMPS transfer.", 1),
    # Benign financial & enterprise messages (0)
    ("Your monthly e-statement for ending 4821 is now available inside your official mobile banking app.", 0),
    ("Reminder: never share your OTP, UPI PIN, CVV, or password with anyone. Our staff will never ask for them.", 0),
    ("Scheduled system maintenance will occur on Sunday from 02:00 to 04:00 UTC. No action is required.", 0),
    ("Your direct deposit of $2,450.00 from Acme Payroll has been credited to your checking account.", 0),
    ("Thank you for your payment of Rs 850.00 to Metro Utility Services. Receipt #MU-90821 is attached.", 0),
    ("Quarterly security awareness training is due next Friday. Access the course through the internal intranet.", 0),
    ("Your order #AMZ-77412 has shipped and is expected to arrive Thursday between 9am and 5pm.", 0),
    ("Meeting invitation: Q3 Risk & Compliance Review at 10:30 AM in Conference Room B.", 0),
    ("Two-factor authentication sign-in approved from your registered macOS workstation.", 0),
    ("Your credit card statement balance is $312.40 with minimum payment due on the 25th.", 0),
    ("GitHub pull request #412 approved and merged into main branch by engineering lead.", 0),
    ("Invoice #2026-091 for cloud hosting services is paid in full via autopay.", 0),
    ("Welcome to Spot the Fake security digest. Zero critical alerts were triggered in this morning check.", 0),
    ("UPI transaction successful: Rs 240.00 paid to FreshMart Groceries. Ref 4192837465.", 0),
    ("Your flight itinerary for Monday departure is confirmed. Check-in opens 24 hours prior.", 0),
    ("HR reminder: please review the updated employee benefits handbook when convenient.", 0),
    ("Monthly salary credit notification: your payroll transfer has been processed for this cycle.", 0),
    ("Your savings account interest credit of Rs 412.50 has been posted for Q3.", 0),
    ("Calendar invite: weekly engineering standup moved to 10:00 AM tomorrow.", 0),
    ("Your online purchase receipt from CloudBooks Store is archived in your order history.", 0),
]


class PhishingTextClassifier:
    """Thread-safe TF-IDF + LogisticRegression text classifier for phishing and payment scams."""

    def __init__(self):
        self._lock = threading.Lock()
        self._pipeline: Pipeline | None = None
        self._train_time_ms: float = 0.0

    def _ensure_trained(self) -> Pipeline:
        if self._pipeline is not None:
            return self._pipeline
        with self._lock:
            if self._pipeline is not None:
                return self._pipeline
            start = time.perf_counter()
            texts = [t for t, _ in _TRAINING_CORPUS]
            labels = [y for _, y in _TRAINING_CORPUS]
            pipeline = Pipeline([
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, max_features=3000, sublinear_tf=True)),
                ("clf", LogisticRegression(C=3.0, max_iter=500, class_weight="balanced", random_state=42)),
            ])
            pipeline.fit(texts, labels)
            self._train_time_ms = round((time.perf_counter() - start) * 1000, 2)
            self._pipeline = pipeline
            return pipeline

    def predict(self, text: str) -> dict[str, Any]:
        clean = (text or "").strip()
        if not clean:
            return {
                "phishing_probability": 0.0,
                "label": "benign",
                "top_terms": [],
                "model": "tfidf-logreg-v1",
            }
        pipeline = self._ensure_trained()
        probs = pipeline.predict_proba([clean])[0]
        phishing_prob = float(probs[1])

        # Extract top contributing n-grams for explainability
        vectorizer: TfidfVectorizer = pipeline.named_steps["tfidf"]
        clf: LogisticRegression = pipeline.named_steps["clf"]
        vec = vectorizer.transform([clean])
        feature_names = vectorizer.get_feature_names_out()
        coefs = clf.coef_[0]
        contributions = []
        for idx in vec.nonzero()[1]:
            contrib = float(vec[0, idx] * coefs[idx])
            if contrib > 0:
                contributions.append((feature_names[idx], round(contrib, 4)))
        contributions.sort(key=lambda item: item[1], reverse=True)

        return {
            "phishing_probability": round(phishing_prob, 4),
            "label": "phishing_or_scam" if phishing_prob >= 0.55 else "benign",
            "top_terms": [term for term, _ in contributions[:6]],
            "model": "tfidf-logreg-v1",
        }


phishing_text_classifier = PhishingTextClassifier()
