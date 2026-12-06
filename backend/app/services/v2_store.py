"""MongoDB + thread-safe in-memory repository for Spot the Fake 2.0 (GAAI-MMIS) collections."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from app.services.authentication import AuthStoreUnavailable, get_auth_store


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat()


def _retention_days() -> int:
    try:
        return max(7, min(int(os.getenv("SECURITY_EVENT_RETENTION_DAYS", "180")), 3650))
    except ValueError:
        return 180


class GAAIRepository:
    """Repository backed by MongoDB when configured, with bounded memory fallback for offline dev/tests."""

    COLLECTIONS = (
        "threat_assessments",
        "multimodal_analysis",
        "security_incidents",
        "agent_executions",
        "threat_indicators",
        "financial_fraud_events",
        "model_predictions",
        "response_approvals",
        "audit_logs",
        "knowledge_documents",
        "financial_brands",
    )

    def __init__(self):
        self._lock = threading.Lock()
        self._memory: dict[str, deque[dict[str, Any]]] = {
            name: deque(maxlen=500) for name in self.COLLECTIONS
        }
        self._last_audit_hash = "0" * 64
        self._indexed_db_id: int | None = None

    def _get_mongo_db(self):
        try:
            store = get_auth_store()
            db = getattr(store, "db", None)
            if db is not None and id(db) != self._indexed_db_id:
                self._ensure_indexes(db)
                self._indexed_db_id = id(db)
            return db
        except AuthStoreUnavailable:
            return None

    def _ensure_indexes(self, db) -> None:
        try:
            for col_name in (
                "threat_assessments",
                "multimodal_analysis",
                "security_incidents",
                "agent_executions",
                "financial_fraud_events",
                "model_predictions",
                "response_approvals",
                "audit_logs",
            ):
                col = db[col_name]
                col.create_index([("account_id", 1), ("created_at", -1)], name=f"{col_name}_acct_created")
                col.create_index("expires_at", expireAfterSeconds=0, name=f"{col_name}_ttl")
            db["threat_indicators"].create_index("indicator_key", unique=True, name="indicator_key_unique")
            db["financial_brands"].create_index("brand_id", unique=True, name="financial_brand_id_unique")
            db["knowledge_documents"].create_index("doc_id", unique=True, name="knowledge_doc_id_unique")
        except Exception:
            # Index creation failures should not crash inference endpoints.
            pass

    def insert(self, collection: str, document: dict[str, Any], account_id: str | None = None) -> dict[str, Any]:
        doc = dict(document)
        now = utc_now()
        doc.setdefault("_id", str(uuid.uuid4()))
        doc.setdefault("created_at", now.isoformat())
        if account_id:
            doc["account_id"] = account_id
        doc.setdefault("expires_at", now + timedelta(days=_retention_days()))

        db = self._get_mongo_db()
        if db is not None:
            try:
                db[collection].insert_one(dict(doc))
                return doc
            except Exception:
                pass

        with self._lock:
            self._memory[collection].appendleft(doc)
        return doc

    def upsert(self, collection: str, key_field: str, key_value: str, document: dict[str, Any]) -> dict[str, Any]:
        doc = dict(document)
        doc[key_field] = key_value
        doc.setdefault("updated_at", utc_now_iso())

        db = self._get_mongo_db()
        if db is not None:
            try:
                db[collection].update_one(
                    {key_field: key_value},
                    {"$set": doc, "$setOnInsert": {"_id": str(uuid.uuid4()), "created_at": utc_now_iso()}},
                    upsert=True,
                )
                return doc
            except Exception:
                pass

        with self._lock:
            bucket = self._memory[collection]
            for idx, existing in enumerate(bucket):
                if existing.get(key_field) == key_value:
                    merged = {**existing, **doc}
                    bucket[idx] = merged
                    return merged
            doc.setdefault("_id", str(uuid.uuid4()))
            doc.setdefault("created_at", utc_now_iso())
            bucket.appendleft(doc)
        return doc

    def list_items(
        self,
        collection: str,
        account_id: str | None = None,
        limit: int = 50,
        filters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        query: dict[str, Any] = dict(filters or {})
        if account_id:
            query["account_id"] = account_id

        db = self._get_mongo_db()
        if db is not None:
            try:
                cursor = db[collection].find(query).sort("created_at", -1).limit(max(1, min(limit, 200)))
                return [self._serialize(item) for item in cursor]
            except Exception:
                pass

        with self._lock:
            items = list(self._memory[collection])

        results = []
        for item in items:
            if account_id and item.get("account_id") not in {account_id, None}:
                continue
            if filters and any(item.get(k) != v for k, v in filters.items()):
                continue
            results.append(self._serialize(item))
            if len(results) >= limit:
                break
        return results

    def find_one(
        self,
        collection: str,
        key_field: str,
        key_value: str,
        account_id: str | None = None,
    ) -> dict[str, Any] | None:
        query: dict[str, Any] = {key_field: key_value}
        if account_id:
            query["account_id"] = account_id

        db = self._get_mongo_db()
        if db is not None:
            try:
                found = db[collection].find_one(query)
                return self._serialize(found) if found else None
            except Exception:
                pass

        with self._lock:
            for item in self._memory[collection]:
                if item.get(key_field) == key_value and (
                    not account_id or item.get("account_id") in {account_id, None}
                ):
                    return self._serialize(item)
        return None

    def update_one(
        self,
        collection: str,
        key_field: str,
        key_value: str,
        updates: dict[str, Any],
        account_id: str | None = None,
    ) -> dict[str, Any] | None:
        patch = {**updates, "updated_at": utc_now_iso()}
        query: dict[str, Any] = {key_field: key_value}
        if account_id:
            query["account_id"] = account_id

        db = self._get_mongo_db()
        if db is not None:
            try:
                db[collection].update_one(query, {"$set": patch})
                found = db[collection].find_one(query)
                if found:
                    return self._serialize(found)
            except Exception:
                pass

        with self._lock:
            bucket = self._memory[collection]
            for idx, item in enumerate(bucket):
                if item.get(key_field) == key_value and (
                    not account_id or item.get("account_id") in {account_id, None}
                ):
                    updated = {**item, **patch}
                    bucket[idx] = updated
                    return self._serialize(updated)
        return None

    def append_audit_log(
        self,
        actor: str,
        action: str,
        target_type: str,
        target_id: str,
        outcome: str,
        details: dict[str, Any] | None = None,
        account_id: str | None = None,
    ) -> dict[str, Any]:
        """Write a tamper-evident hash-chained audit record."""
        with self._lock:
            prev_hash = self._last_audit_hash
            timestamp = utc_now_iso()
            payload = {
                "audit_id": str(uuid.uuid4()),
                "timestamp": timestamp,
                "actor": actor,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "outcome": outcome,
                "details": details or {},
                "prev_hash": prev_hash,
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            payload["entry_hash"] = entry_hash
            self._last_audit_hash = entry_hash
        return self.insert("audit_logs", payload, account_id=account_id)

    def verify_audit_chain(self) -> dict[str, Any]:
        logs = list(reversed(self.list_items("audit_logs", limit=200)))
        if not logs:
            return {"valid": True, "checked_entries": 0}
        for entry in logs:
            core = {
                "audit_id": entry.get("audit_id"),
                "timestamp": entry.get("timestamp"),
                "actor": entry.get("actor"),
                "action": entry.get("action"),
                "target_type": entry.get("target_type"),
                "target_id": entry.get("target_id"),
                "outcome": entry.get("outcome"),
                "details": entry.get("details", {}),
                "prev_hash": entry.get("prev_hash"),
            }
            expected = hashlib.sha256(
                json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if expected != entry.get("entry_hash"):
                return {"valid": False, "checked_entries": len(logs), "broken_audit_id": entry.get("audit_id")}
        return {"valid": True, "checked_entries": len(logs)}

    @staticmethod
    def _serialize(doc: dict[str, Any]) -> dict[str, Any]:
        clean = dict(doc)
        if "_id" in clean:
            clean["_id"] = str(clean["_id"])
        clean.pop("expires_at", None)
        return clean


gaai_repository = GAAIRepository()
