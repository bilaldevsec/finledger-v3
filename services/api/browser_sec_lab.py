import html
import os

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse

router = APIRouter(prefix="/api/v1/stage9", tags=["browser-security"])
HARDENED_MODE = os.getenv("HARDENED_MODE", "false").lower() == "true"

ALLOWED_ORIGINS = {"https://app.finledger.local"}
HARDENED_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "require-trusted-types-for 'script'; "
    "trusted-types dompurify;"
)


@router.get("/cors-profile")
def cors_profile(request: Request, response: Response):
    origin = request.headers.get("origin", "")

    if HARDENED_MODE:
        response.headers["Vary"] = "Origin"
        if origin in ALLOWED_ORIGINS:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
    else:
        # Vulnerable mode: blindly reflects ANY Origin (including 'null' or attacker domains)
        if origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"

    return {"tenant": "tenant-alpha", "plan": "enterprise", "hardened_mode": HARDENED_MODE}


@router.get("/invoice-preview", response_class=HTMLResponse)
def invoice_preview(note: str = "Standard invoice"):
    if HARDENED_MODE:
        safe_note = html.escape(note, quote=True)
        body = f"<!doctype html><html><body><h1>FinLedger Preview</h1><p id='note'>{safe_note}</p></body></html>"
        headers = {
            "Content-Security-Policy": HARDENED_CSP,
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }
        return HTMLResponse(content=body, headers=headers)

    # Vulnerable mode: raw HTML interpolation + missing CSP / Trusted Types / nosniff / HSTS
    body = f"<!doctype html><html><body><h1>FinLedger Preview</h1><p id='note'>{note}</p></body></html>"
    return HTMLResponse(content=body)