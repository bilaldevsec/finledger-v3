import os
from typing import Dict

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1/authz", tags=["authz"])
HARDENED_MODE = os.getenv("HARDENED_MODE", "false").lower() == "true"

# Simulated verified caller identities (issued after Auth/MFA/OIDC)
DEMO_TOKENS: Dict[str, dict] = {
    "tok-analyst-alpha": {"sub": "analyst@alpha.local", "role": "analyst", "tenant_id": "tenant-alpha"},
    "tok-admin-alpha": {"sub": "admin@alpha.local", "role": "admin", "tenant_id": "tenant-alpha"},
    "tok-analyst-beta": {"sub": "analyst@beta.local", "role": "analyst", "tenant_id": "tenant-beta"},
}

INVOICES: Dict[str, dict] = {
    "inv-alpha-101": {
        "id": "inv-alpha-101",
        "tenant_id": "tenant-alpha",
        "amount_cents": 250000,
        "status": "pending",
        "note": "Q4 cloud invoice",
    },
    "inv-beta-202": {
        "id": "inv-beta-202",
        "tenant_id": "tenant-beta",
        "amount_cents": 990000,
        "status": "paid",
        "note": "Confidential Beta payroll",
    },
}


class InvoiceUpdateAllowlist(BaseModel):
    # Strict DTO: ONLY 'note' is writable by a regular analyst
    note: str


def _get_caller(request: Request) -> dict:
    auth = request.headers.get("Authorization", "")
    token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
    caller = DEMO_TOKENS.get(token)
    if not caller:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return caller


@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: str, request: Request):
    caller = _get_caller(request)
    inv = INVOICES.get(invoice_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Invoice not found")

    if HARDENED_MODE and inv["tenant_id"] != caller["tenant_id"]:
        # Return 404 (not 403) to avoid confirming cross-tenant object existence
        raise HTTPException(status_code=404, detail="Invoice not found")

    return inv


@router.post("/admin/export-all")
def admin_export_all(request: Request):
    caller = _get_caller(request)
    if HARDENED_MODE and caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")

    if HARDENED_MODE:
        # Even admins only export their own tenant's invoices
        return {
            "exported": [i for i in INVOICES.values() if i["tenant_id"] == caller["tenant_id"]]
        }
    return {"exported": list(INVOICES.values())}


@router.patch("/invoices/{invoice_id}")
async def update_invoice(invoice_id: str, request: Request):
    caller = _get_caller(request)
    inv = INVOICES.get(invoice_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Invoice not found")

    if HARDENED_MODE and inv["tenant_id"] != caller["tenant_id"]:
        raise HTTPException(status_code=404, detail="Invoice not found")

    raw_body = await request.json()
    if HARDENED_MODE:
        # Strict allowlist DTO: ignores/strips extra fields like 'status' or 'tenant_id'
        clean = InvoiceUpdateAllowlist(**raw_body)
        inv["note"] = clean.note
        return inv

    # Vulnerable mode: blind dict.update() enables Mass Assignment
    inv.update(raw_body)
    return inv