import os
from fastapi import FastAPI, Request
from auth_lab import router as auth_router
from oidc_jwt_lab import router as oidc_router
from authz_lab import router as authz_router
from sqli_xxe_lab import router as sqli_xxe_router
from ssrf_race_lab import router as ssrf_race_router
from encoding_lab import router as encoding_router
from browser_sec_lab import router as browser_sec_router
from ai_sec_lab import router as ai_sec_router

HARDENED_MODE = os.getenv("HARDENED_MODE", "false").lower() == "true"
app = FastAPI(
    title="FinLedger Cloud API",
    version="3.0.0",
    docs_url=None if HARDENED_MODE else "/docs",
    openapi_url=None if HARDENED_MODE else "/openapi.json",
)
app.include_router(auth_router)
app.include_router(oidc_router)
app.include_router(authz_router)
app.include_router(sqli_xxe_router)
app.include_router(ssrf_race_router)
app.include_router(encoding_router)
app.include_router(browser_sec_router)
app.include_router(ai_sec_router)


@app.get("/api/v1/health")
def health(request: Request):
    return {
        "service": "finledger-api",
        "status": "ok",
        "host": request.headers.get("host"),
        "hardened_mode": HARDENED_MODE,
    }