"""
Access Approvals Routes
Endpoints for submitting, approving, rejecting, and revoking time-bounded privilege elevations.
"""

import logging
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from src.vault_db.api.dependencies import get_engine
from src.vault_db.auth.dependencies import AuthenticatedUser, get_current_user, require_role
from src.vault_db.api.models import CreateAccessRequest

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/approvals", tags=["Access Approvals"])


@router.post("/request")
async def request_access_elevation(
    req: CreateAccessRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    """
    Submits a time-bounded (e.g. 24h) privilege elevation request.
    Requires authentication; non-admin callers can only request elevation for themselves.
    """
    eng = get_engine()
    client_ip = request.client.host if request.client else "127.0.0.1"
    target_email = (
        req.user_email
        if current_user.role.lower() == "admin" and req.user_email
        else current_user.email
    )
    try:
        created = eng.approvals.create_request(
            user_email=target_email,
            requested_role=req.requested_role,
            requested_table=req.requested_table,
            duration_hours=req.duration_hours,
            reason=req.reason,
            client_ip=client_ip,
        )
        return created
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("")
@router.get("/")
async def list_access_approvals(
    status: Optional[str] = Query(default=None, description="Filter by status (PENDING, APPROVED, REJECTED, EXPIRED, REVOKED)"),
    user: Optional[str] = Query(default=None, description="Filter by user email"),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    """Lists access elevation requests. Non-admin/non-auditor callers only see their own requests."""
    eng = get_engine()
    effective_user = user if current_user.role.lower() in ("admin", "auditor") else current_user.email
    return eng.approvals.list_requests(status=status, user_email=effective_user)


@router.post("/{request_id}/approve")
async def approve_access_request(
    request_id: int,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_role(["admin"])),
):
    """
    Manager/Admin approves a pending 24-hour access request.
    Strictly enforces admin authentication and disallows self-approval.
    """
    eng = get_engine()
    client_ip = request.client.host if request.client else "127.0.0.1"
    acting_email = current_user.email

    req_rows, _, _ = eng.postgres.execute_query(
        "SELECT user_email, requested_role FROM app_data.access_requests WHERE id = %s;",
        (request_id,)
    )
    if not req_rows:
        raise HTTPException(status_code=404, detail=f"Access request #{request_id} does not exist.")

    req_user_email = (req_rows[0][0] or "").lower()
    if acting_email.lower() == req_user_email:
        raise HTTPException(status_code=403, detail="Self-approval is forbidden. Another reviewer must approve.")

    try:
        result = eng.approvals.approve_request(request_id, reviewer_email=acting_email, client_ip=client_ip)
        return result
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/{request_id}/reject")
async def reject_access_request(
    request_id: int,
    request: Request,
    reason: Optional[str] = Query(default=None),
    current_user: AuthenticatedUser = Depends(require_role(["admin"])),
):
    """Rejects a pending access request and records refusal in immutable audit log."""
    eng = get_engine()
    client_ip = request.client.host if request.client else "127.0.0.1"
    acting_email = current_user.email

    req_rows, _, _ = eng.postgres.execute_query(
        "SELECT user_email, requested_role FROM app_data.access_requests WHERE id = %s;",
        (request_id,)
    )
    if not req_rows:
        raise HTTPException(status_code=404, detail=f"Access request #{request_id} does not exist.")

    req_user_email = (req_rows[0][0] or "").lower()
    if acting_email.lower() == req_user_email:
        raise HTTPException(status_code=403, detail="Self-rejection is not permitted via reviewer workflow.")

    try:
        result = eng.approvals.reject_request(request_id, reviewer_email=acting_email, reason=reason, client_ip=client_ip)
        return result
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/{request_id}/revoke")
async def revoke_access_request(
    request_id: int,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_role(["admin"])),
):
    """Immediately revokes an active approved elevation before its 24h expiration."""
    eng = get_engine()
    client_ip = request.client.host if request.client else "127.0.0.1"
    try:
        result = eng.approvals.revoke_request(request_id, reviewer_email=current_user.email, client_ip=client_ip)
        return result
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
