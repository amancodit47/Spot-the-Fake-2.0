"""Narrow, auditable recognition of search-result URLs.

Query text is user intent, not destination identity. These rules suppress only
query-derived URL signals for exact search hosts and result paths. The model
still receives and scores the complete URL for diagnostics.
"""

from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from ml.inference.url_features import extract_url_features


@dataclass(frozen=True)
class SearchEngine:
    name: str
    paths: frozenset[str]
    query_keys: frozenset[str]


SUPPORTED_SEARCH_HOSTS = {
    "google.com": SearchEngine("Google", frozenset({"/search"}), frozenset({"q"})),
    "www.google.com": SearchEngine("Google", frozenset({"/search"}), frozenset({"q"})),
    "bing.com": SearchEngine("Bing", frozenset({"/search"}), frozenset({"q"})),
    "www.bing.com": SearchEngine("Bing", frozenset({"/search"}), frozenset({"q"})),
    "duckduckgo.com": SearchEngine("DuckDuckGo", frozenset({"/", "/html/"}), frozenset({"q"})),
    "www.duckduckgo.com": SearchEngine("DuckDuckGo", frozenset({"/", "/html/"}), frozenset({"q"})),
    "search.yahoo.com": SearchEngine("Yahoo", frozenset({"/search"}), frozenset({"p"})),
    "search.brave.com": SearchEngine("Brave Search", frozenset({"/search"}), frozenset({"q"})),
    "ecosia.org": SearchEngine("Ecosia", frozenset({"/search"}), frozenset({"q"})),
    "www.ecosia.org": SearchEngine("Ecosia", frozenset({"/search"}), frozenset({"q"})),
}


def identify_search_page(value: str) -> dict | None:
    """Recognize an exact supported result page, including an empty search."""
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        engine = SUPPORTED_SEARCH_HOSTS.get(host)
        if not engine or parsed.path not in engine.paths:
            return None
        return {"is_search_result_url": True, "engine": engine.name}
    except (UnicodeError, ValueError):
        return None


def identify_search_url(value: str) -> dict | None:
    """Return query-risk context only for exact host/path/query combinations."""
    page = identify_search_page(value)
    if not page:
        return None
    try:
        parsed = urlsplit(value)
        engine = SUPPORTED_SEARCH_HOSTS[parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")]
        query_keys = {
            key.lower()
            for key, query_value in parse_qsl(parsed.query, keep_blank_values=True)
            if query_value.strip()
        }
        if not query_keys.intersection(engine.query_keys):
            return None
        return {
            **page,
            "excluded_query_signals": ["suspicious_keywords", "encoded_characters"],
            "model_probability_includes_query": True,
        }
    except (UnicodeError, ValueError):
        return None


def risk_features_for_url(value: str, features: dict) -> tuple[dict, dict | None]:
    """Remove query-only keyword/encoding contributions from heuristic points."""
    context = identify_search_url(value)
    if not context:
        return features, None
    try:
        parsed = urlsplit(value)
        destination_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
        destination_features = extract_url_features(destination_url)
    except (UnicodeError, ValueError):
        return features, None

    scoring_features = dict(features)
    for key in (
        "SuspiciousKeywordCount",
        "HasObfuscation",
        "NoOfObfuscatedChar",
        "ObfuscationRatio",
    ):
        if key in destination_features:
            scoring_features[key] = destination_features[key]
    return scoring_features, context


def page_signals_for_risk(value: str, signals: dict) -> tuple[dict, dict | None]:
    """Keep structured evidence, but ignore generic result-page text signals.

    Text on a search results page can be the query echoed back or snippets and
    AI-generated summaries about the searched topic. The extension sends only
    aggregate counts, so the backend cannot reliably attribute those phrases
    to a credential form or to Google's own interface. Form, frame, and brand
    evidence remains available to the risk engine.
    """
    context = identify_search_page(value)
    if not context:
        return signals, None
    scoring_signals = dict(signals)
    excluded = []
    for field, neutral_value in (
        ("suspicious_text_count", 0),
        ("urgency_signal", False),
        ("payment_signal", False),
    ):
        if scoring_signals.get(field) not in (None, neutral_value):
            excluded.append(field)
        scoring_signals[field] = neutral_value
    return scoring_signals, {
        **context,
        "excluded_query_signals": (
            identify_search_url(value) or {}
        ).get("excluded_query_signals", []),
        "excluded_page_signals": excluded,
        "model_probability_includes_query": bool(urlsplit(value).query),
    }
