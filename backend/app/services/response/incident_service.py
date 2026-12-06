"""Controlled incident response and human-approval workflow service (Module 6)."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException

from app.services.v2_store import gaai_repository, utc_now_iso


_PROHIBITED_AUTONOMOUS_ACTIONS = {
    "disable_bank_account",
    "freeze_customer_funds",
    "execute_transaction",
    "modify_iam_permissions",
    "execute_shell_command",
}


class IncidentService:
    def create_incident(
        self,
        title: str,
        description: str,
        severity: str,
        category: str,
        assessment_id: str | None = None,
        indicators: list[str] | None = None,
        recommended_actions: list[dict[str, Any]] | None = None,
        actor: str = "system",
        account_id: str | None = None,
    ) -> dict[str, Any]:
        incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        doc = {
            "incident_id": incident_id,
            "title": title.strip(),
            "description": description.strip(),
            "severity": severity,
            "category": category,
            "status": "awaiting_approval" if severity in {"High", "Critical"} else "open",
            "assessment_id": assessment_id,
            "indicators": (indicators or [])[:30],
            "recommended_actions": recommended_actions or [],
            "approvals": [],
            "assigned_to": None,
            "resolution_notes": "",
            "created_at": utc_now_iso(),
            "updated_at": utc_now_iso(),
        }
        saved = gaai_repository.insert("security_incidents", doc, account_id=account_id)
        gaai_repository.append_audit_log(
            actor=actor,
            action="incident_created",
            target_type="incident",
            target_id=incident_id,
            outcome="success",
            details={"severity": severity, "category": category, "assessment_id": assessment_id},
            account_id=account_id,
        )
        return gaai_repository._serialize(saved)

    def list_incidents(self, account_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        return gaai_repository.list_items("security_incidents", account_id=account_id, limit=limit)

    def get_incident(self, incident_id: str, account_id: str | None = None) -> dict[str, Any] | None:
        return gaai_repository.find_one("security_incidents", "incident_id", incident_id, account_id=account_id)

    def update_incident(
        self,
        incident_id: str,
        updates: dict[str, Any],
        actor: str = "analyst",
        account_id: str | None = None,
    ) -> dict[str, Any]:
        clean_updates = {k: v for k, v in updates.items() if v is not None}
        updated = gaai_repository.update_one(
            "security_incidents", "incident_id", incident_id, clean_updates, account_id=account_id
        )
        if not updated:
            raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
        gaai_repository.append_audit_log(
            actor=actor,
            action="incident_updated",
            target_type="incident",
            target_id=incident_id,
            outcome="success",
            details=clean_updates,
            account_id=account_id,
        )
        return updated

    def process_approval(
        self,
        incident_id: str,
        action_id: str,
        action_type: str,
        decision: str,
        notes: str = "",
        actor: str = "admin",
        account_id: str | None = None,
    ) -> dict[str, Any]:
        if action_type.lower() in _PROHIBITED_AUTONOMOUS_ACTIONS:
            gaai_repository.append_audit_log(
                actor=actor,
                action="prohibited_action_blocked",
                target_type="incident",
                target_id=incident_id,
                outcome="blocked",
                details={"action_type": action_type},
                account_id=account_id,
            )
            raise HTTPException(
                status_code=403,
                detail=f"Action '{action_type}' is strictly prohibited by Spot the Fake safety policy.",
            )

        incident = self.get_incident(incident_id, account_id=account_id)
        if not incident:
            raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")

        approval_record = {
            "approval_id": f"APR-{uuid.uuid4().hex[:8].upper()}",
            "incident_id": incident_id,
            "action_id": action_id,
            "action_type": action_type,
            "decision": decision,
            "notes": notes.strip(),
            "decided_by": actor,
            "decided_at": utc_now_iso(),
        }
        gaai_repository.insert("response_approvals", approval_record, account_id=account_id)

        approvals = list(incident.get("approvals", []))
        approvals.append(approval_record)
        new_status = incident.get("status", "open")
        if decision == "approved":
            new_status = "mitigated"
        elif decision == "reverted":
            new_status = "investigating"

        updated = gaai_repository.update_one(
            "security_incidents",
            "incident_id",
            incident_id,
            {"approvals": approvals, "status": new_status},
            account_id=account_id,
        )
        gaai_repository.append_audit_log(
            actor=actor,
            action=f"response_{decision}",
            target_type="incident",
            target_id=incident_id,
            outcome="success",
            details={"action_id": action_id, "action_type": action_type, "notes": notes[:120]},
            account_id=account_id,
        )
        return {"approval": approval_record, "incident": updated}


incident_service = IncidentService()
