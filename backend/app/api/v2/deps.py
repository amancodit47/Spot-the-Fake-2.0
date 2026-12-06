"""Shared request context and RBAC helpers for /api/v2 routes."""

from __future__ import annotations

import os
from fastapi import Request

from app.services.authentication import optional_authenticated_user, require_authenticated_user
from app.services.security_controls import require_role


def get_v2_actor(request: Request, required_roles: set[str] | None = None) -> tuple[str | None, str]:
    """Return (account_id, actor_label). Enforces strict auth when ENFORCE_V2_AUTH=true."""
    enforce = os.getenv("ENFORCE_V2_AUTH", "false").strip().lower() in {"1", "true", "yes", "on"}
    user = require_authenticated_user(request) if enforce else optional_authenticated_user(request)
    if user:
        if required_roles:
            require_role(user, required_roles)
        return str(user["_id"]), str(user.get("email", user["_id"]))
    return None, "operator"
