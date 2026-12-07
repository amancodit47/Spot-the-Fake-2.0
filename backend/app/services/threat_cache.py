"""Account-scoped synchronization of minimized extension threat metadata."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from pymongo.errors import PyMongoError

from app.services.authentication import AuthStoreUnavailable
from app.services.security_events import SecurityEventStoreUnavailable


class ThreatCacheRepository:
    def __init__(self, database):
        self.entries = database["synchronized_threat_cache"]
        self.removals = database["synchronized_threat_cache_removals"]
        self.scan_references = database["security_scan_references"]

    def ensure_indexes(self) -> None:
        self.entries.create_index(
            [("account_id", 1), ("cache_id", 1)],
            unique=True,
            name="account_cache_entry_unique",
        )
        self.entries.create_index(
            [("account_id", 1), ("expires_at", -1)],
            name="account_cache_expiry",
        )
        self.entries.create_index(
            "purge_at",
            expireAfterSeconds=0,
            name="cache_metadata_retention_ttl",
        )
        self.removals.create_index(
            [("account_id", 1), ("cache_id", 1)],
            unique=True,
            name="account_cache_removal_unique",
        )
        self.removals.create_index(
            "purge_at",
            expireAfterSeconds=0,
            name="cache_removal_retention_ttl",
        )

    def sync_entries(self, account_id: str, entries: list[dict]) -> dict:
        accepted = 0
        rejected = 0
        removed_cache_ids = set()
        now = datetime.now(timezone.utc)
        try:
            for entry in entries:
                reference_hash = hashlib.sha256(entry["scan_reference"].encode("ascii")).hexdigest()
                scan = self.scan_references.find_one({
                    "reference_hash": reference_hash,
                    "account_id": account_id,
                    "source": "extension",
                    "allowed": False,
                    "risk_level": "HIGH",
                    "risk_points": {"$gte": 6},
                    "phishing_probability": {"$gte": 0.95},
                })
                if not scan:
                    rejected += 1
                    continue

                removal = self.removals.find_one({
                    "account_id": account_id,
                    "cache_id": entry["cache_id"],
                    "purge_at": {"$gt": now},
                })
                if removal and removal["removed_at"] >= scan["created_at"]:
                    rejected += 1
                    removed_cache_ids.add(entry["cache_id"])
                    continue

                expires_at = scan["expires_at"]
                document = {
                    "account_id": account_id,
                    "cache_id": entry["cache_id"],
                    "hostname": scan["hostname"],
                    "category": "malicious_domain" if entry["kind"] == "domain" else "phishing",
                    "risk_level": scan["risk_level"],
                    "kind": entry["kind"],
                    "created_at": scan["created_at"],
                    "expires_at": expires_at,
                    "purge_at": expires_at + timedelta(days=90),
                    "last_synced_at": now,
                }
                self.entries.update_one(
                    {"account_id": account_id, "cache_id": entry["cache_id"]},
                    {"$set": document, "$setOnInsert": {"_id": str(uuid.uuid4())}},
                    upsert=True,
                )
                if removal:
                    self.removals.delete_one({
                        "account_id": account_id,
                        "cache_id": entry["cache_id"],
                    })
                accepted += 1
            removed_cache_ids.update(
                item["cache_id"]
                for item in self.removals.find(
                    {"account_id": account_id, "purge_at": {"$gt": now}},
                    {"cache_id": 1},
                )
            )
            return {
                "accepted": accepted,
                "rejected": rejected,
                "removed_cache_ids": sorted(removed_cache_ids),
            }
        except (PyMongoError, AuthStoreUnavailable) as exc:
            raise SecurityEventStoreUnavailable("Threat cache storage is unavailable.") from exc

    def list_entries(
        self,
        account_id: str,
        page: int,
        page_size: int,
        status: str | None,
        category: str | None,
        risk_level: str | None,
    ) -> dict:
        now = datetime.now(timezone.utc)
        query: dict = {"account_id": account_id, "purge_at": {"$gt": now}}
        if status == "active":
            query["expires_at"] = {"$gt": now}
        elif status == "expired":
            query["expires_at"] = {"$lte": now}
        if category:
            query["category"] = category
        if risk_level:
            query["risk_level"] = risk_level
        try:
            total = self.entries.count_documents(query)
            cursor = self.entries.find(
                query,
                {"account_id": 0, "purge_at": 0, "last_synced_at": 0},
            ).sort([("created_at", -1), ("_id", -1)]).skip(
                (page - 1) * page_size
            ).limit(page_size)
            return {"items": list(cursor), "total": total}
        except PyMongoError as exc:
            raise SecurityEventStoreUnavailable("Threat cache storage is unavailable.") from exc

    def delete_entry(self, account_id: str, cache_id: str) -> bool:
        try:
            query = {"account_id": account_id, "cache_id": cache_id}
            if not self.entries.find_one(query, {"_id": 1}):
                return False
            now = datetime.now(timezone.utc)
            self.removals.update_one(
                query,
                {"$set": {
                    "account_id": account_id,
                    "cache_id": cache_id,
                    "removed_at": now,
                    "purge_at": now + timedelta(days=90),
                }},
                upsert=True,
            )
            return self.entries.delete_one(query).deleted_count == 1
        except PyMongoError as exc:
            raise SecurityEventStoreUnavailable("Threat cache storage is unavailable.") from exc

    def clear_user(self, account_id: str) -> int:
        try:
            now = datetime.now(timezone.utc)
            for entry in self.entries.find(
                {"account_id": account_id}, {"cache_id": 1}
            ):
                self.removals.update_one(
                    {"account_id": account_id, "cache_id": entry["cache_id"]},
                    {"$set": {
                        "account_id": account_id,
                        "cache_id": entry["cache_id"],
                        "removed_at": now,
                        "purge_at": now + timedelta(days=90),
                    }},
                    upsert=True,
                )
            return self.entries.delete_many({"account_id": account_id}).deleted_count
        except PyMongoError as exc:
            raise SecurityEventStoreUnavailable("Threat cache storage is unavailable.") from exc


class LocalThreatCacheRepository:
    """In-memory dev threat cache repository used when LocalDevAuthStore is active."""

    def sync_entries(self, account_id: str, entries: list[dict]) -> dict:
        return {"accepted": 0, "rejected": len(entries), "removed_cache_ids": []}

    def list_entries(self, account_id: str, page: int, page_size: int, status: str | None = None, category: str | None = None) -> dict:
        return {"items": [], "total": 0}

    def delete_entry(self, account_id: str, cache_id: str) -> bool:
        return False

    def clear_entries(self, account_id: str) -> int:
        return 0


_repository: ThreatCacheRepository | LocalThreatCacheRepository | None = None


def get_threat_cache_repository() -> ThreatCacheRepository | LocalThreatCacheRepository:
    global _repository
    if _repository is not None:
        return _repository
    try:
        import os
        from app.services.authentication import get_auth_store

        store = get_auth_store()
        if getattr(store, "db", None) is None and os.getenv("APP_ENV", "development").lower() != "production":
            _repository = LocalThreatCacheRepository()
            return _repository
        repository = ThreatCacheRepository(store.db)
        repository.ensure_indexes()
        _repository = repository
        return repository
    except Exception as exc:
        if isinstance(exc, SecurityEventStoreUnavailable):
            raise
        raise SecurityEventStoreUnavailable("Threat cache storage is unavailable.") from exc
