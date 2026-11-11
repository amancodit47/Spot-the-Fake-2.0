import json
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.services import domain_intelligence as rdap


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self.payload = payload or {"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}]}

    def __enter__(self): return self
    def __exit__(self, *_args): return False
    def iter_bytes(self): yield json.dumps(self.payload).encode()


class FakeClient:
    def __init__(self, response): self.response = response
    def __enter__(self): return self
    def __exit__(self, *_args): return False
    def stream(self, *_args, **_kwargs): return self.response


class DomainIntelligenceTests(unittest.TestCase):
    def setUp(self):
        with rdap._rdap_cache_lock:
            rdap._rdap_cache.clear()
            rdap._rdap_inflight.clear()

    def test_rdap_redirect_is_not_followed_and_keeps_age_unknown(self):
        response = FakeResponse(status_code=302)
        with patch.object(rdap.httpx, "Client", return_value=FakeClient(response)) as client:
            result = rdap._fetch_domain_intelligence("safe.example")
        self.assertEqual(result["domain_age_risk"], "UNKNOWN")
        self.assertIsNone(result["domain_age_days"])
        self.assertIn("not followed", result["lookup_error"])
        self.assertEqual(client.call_args.kwargs["follow_redirects"], False)
        self.assertEqual(client.call_args.kwargs["timeout"], 5.0)

    def test_rdap_timeout_and_malformed_responses_preserve_unknown(self):
        with patch.object(rdap.httpx, "Client", side_effect=TimeoutError):
            timeout = rdap._fetch_domain_intelligence("safe.example")
        self.assertEqual(timeout["domain_age_risk"], "UNKNOWN")
        self.assertIsNone(timeout["domain_age_days"])

        malformed = FakeResponse(payload={"events": [{"eventAction": "registration", "eventDate": "not-a-date"}]})
        with patch.object(rdap.httpx, "Client", return_value=FakeClient(malformed)):
            result = rdap._fetch_domain_intelligence("safe.example")
        self.assertEqual(result["domain_age_risk"], "UNKNOWN")
        self.assertIsNone(result["domain_age_days"])

    def test_same_domain_concurrent_rdap_requests_are_deduplicated(self):
        calls = 0
        def fetch(domain):
            nonlocal calls
            calls += 1
            return {"domain": domain, "registration_available": False, "registration_date": None, "domain_age_days": None, "domain_age_risk": "UNKNOWN", "lookup_error": "offline"}

        with patch.object(rdap, "get_registered_domain", return_value="same.example"), patch.object(rdap, "_fetch_domain_intelligence", side_effect=fetch):
            with ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(rdap.get_domain_intelligence, ["https://same.example/"] * 6))
        self.assertEqual(calls, 1)
        self.assertTrue(all(result["domain_age_risk"] == "UNKNOWN" for result in results))

    def test_rdap_result_cache_stays_bounded(self):
        with patch.object(rdap, "get_registered_domain", side_effect=lambda url: url), patch.object(rdap, "_fetch_domain_intelligence", side_effect=lambda domain: {
            "domain": domain, "registration_available": False, "registration_date": None,
            "domain_age_days": None, "domain_age_risk": "UNKNOWN", "lookup_error": "offline",
        }):
            for index in range(rdap._RDAP_CACHE_MAX_ENTRIES + 20):
                rdap.get_domain_intelligence(f"domain-{index}.example")
        self.assertLessEqual(len(rdap._rdap_cache), rdap._RDAP_CACHE_MAX_ENTRIES)


if __name__ == "__main__":
    unittest.main()
