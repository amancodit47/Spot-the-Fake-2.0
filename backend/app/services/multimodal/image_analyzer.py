"""Visual intelligence & OCR screenshot analyzer (Module 1C).

Important: Visual similarity to a banking portal is NEVER sufficient evidence of fraud
on its own; it must be correlated with domain, URL, and page signals in the Risk Engine.
"""

from __future__ import annotations

import io
from typing import Any

import cv2
import numpy as np
from PIL import Image

from app.services.fraud.financial_brands import financial_brand_registry
from app.services.security_controls import decode_and_validate_image_base64, sanitize_untrusted_text


def _try_ocr(pil_image: Image.Image) -> tuple[str, str]:
    """Attempt OCR via pytesseract if installed and Tesseract binary is present; degrade gracefully."""
    try:
        import pytesseract  # type: ignore
        text = pytesseract.image_to_string(pil_image, timeout=4)
        return sanitize_untrusted_text(text, max_length=4000), "pytesseract"
    except Exception:
        return "", "unavailable"


def _analyze_visual_geometry(rgb_array: np.ndarray) -> dict[str, Any]:
    """Use OpenCV to detect login-card UI structures and dominant color palettes."""
    height, width = rgb_array.shape[:2]
    gray = cv2.cvtColor(rgb_array, cv2.COLOR_RGB2GRAY)
    edges = cv2.Canny(gray, 60, 150)
    contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    rect_boxes = 0
    input_like_boxes = 0
    img_area = max(1, height * width)
    for cnt in contours[:400]:
        x, y, w, h = cv2.boundingRect(cnt)
        area = w * h
        if area < img_area * 0.002:
            continue
        aspect = w / max(1, h)
        # Input field geometry: wide horizontal rectangle
        if 3.0 <= aspect <= 18.0 and 18 <= h <= 85 and w >= 120:
            input_like_boxes += 1
        # Login card container geometry
        elif 0.5 <= aspect <= 2.2 and area >= img_area * 0.04:
            rect_boxes += 1

    # Dominant palette estimation
    hsv = cv2.cvtColor(rgb_array, cv2.COLOR_RGB2HSV)
    mean_rgb = rgb_array.mean(axis=(0, 1))
    sat_mask = hsv[:, :, 1] > 45
    dominant_color = "neutral"
    if np.any(sat_mask):
        hues = hsv[:, :, 0][sat_mask]
        median_hue = float(np.median(hues))
        if median_hue < 12 or median_hue >= 165:
            dominant_color = "red"
        elif 12 <= median_hue < 32:
            dominant_color = "orange/yellow"
        elif 32 <= median_hue < 85:
            dominant_color = "green"
        elif 85 <= median_hue < 130:
            dominant_color = "blue/navy"
        elif 130 <= median_hue < 165:
            dominant_color = "purple"

    login_ui_likely = input_like_boxes >= 2 or (input_like_boxes >= 1 and rect_boxes >= 1)
    return {
        "resolution": f"{width}x{height}",
        "detected_input_boxes": input_like_boxes,
        "detected_card_containers": rect_boxes,
        "login_ui_likely": login_ui_likely,
        "dominant_accent_color": dominant_color,
        "mean_brightness": round(float(mean_rgb.mean()), 1),
    }


def analyze_screenshot(
    image_base64: str,
    claimed_url: str | None = None,
    ocr_text_override: str | None = None,
) -> dict[str, Any]:
    raw_bytes, mime_type = decode_and_validate_image_base64(image_base64)
    pil_img = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
    rgb_array = np.asarray(pil_img)

    geometry = _analyze_visual_geometry(rgb_array)
    ocr_text, ocr_engine = _try_ocr(pil_img)
    if ocr_text_override:
        ocr_text = sanitize_untrusted_text(ocr_text_override, max_length=4000)
        ocr_engine = "user_supplied_ocr" if ocr_engine == "unavailable" else f"{ocr_engine}+supplied"

    brand_claims = financial_brand_registry.detect_impersonation(
        url=claimed_url,
        text=ocr_text,
    )

    score = 0.0
    indicators: list[str] = []
    if geometry["login_ui_likely"]:
        score += 18.0
        indicators.append(
            f"Visual layout analysis detected credential-form geometry ({geometry['detected_input_boxes']} input-like boxes)."
        )

    lower_ocr = ocr_text.lower()
    if any(kw in lower_ocr for kw in ("password", "sign in", "log in", "otp", "pin", "verify account", "netbanking")):
        score += 22.0
        indicators.append("Screenshot text contains authentication/credential prompts.")

    if brand_claims and claimed_url:
        score += 32.0
        indicators.append(
            f"Visual/OCR brand claim ({brand_claims[0]['display_name']}) mismatches claimed URL domain '{brand_claims[0].get('actual_domain')}'."
        )
    elif brand_claims:
        score += 12.0
        indicators.append(
            f"Visual/OCR content references {brand_claims[0]['display_name']}; domain correlation required before concluding impersonation."
        )

    if not ocr_text:
        indicators.append("OCR text unavailable (install Tesseract or supply OCR transcript for full visual-text correlation); layout geometry analyzed via OpenCV.")

    return {
        "score": round(min(100.0, score), 2),
        "confidence": 0.76 if ocr_text else 0.48,
        "mime_type": mime_type,
        "visual_geometry": geometry,
        "ocr_engine": ocr_engine,
        "ocr_excerpt": ocr_text[:300],
        "brand_impersonation": brand_claims,
        "visual_only_caveat": "Visual similarity or login UI layout alone is supporting evidence only and never definitive proof of fraud.",
        "indicators": indicators,
    }
