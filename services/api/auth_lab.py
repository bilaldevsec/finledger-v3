import os, secrets, time
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel
import pyotp
from pwdlib import PasswordHash

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
ph = PasswordHash.recommended()
HARDENED_MODE = os.getenv("HARDENED_MODE", "false").lower() == "true"

TOTP_SECRET = pyotp.random_base32()
DUMMY_HASH = ph.hash("dummy-timing-shield-password")
USERS = {
    "analyst@finledger.local": {"password_hash": ph.hash("FinLedger!2026"), "role": "analyst", "tenant_id": "tenant-alpha", "totp_secret": TOTP_SECRET},
    "admin@finledger.local": {"password_hash": ph.hash("Admin!Vault2026"), "role": "admin", "tenant_id": "tenant-alpha", "totp_secret": TOTP_SECRET},
}
SESSIONS, USED_OTPS, FAILED_ATTEMPTS = {}, set(), {}

class LoginReq(BaseModel):
    email: str
    password: str

class MfaReq(BaseModel):
    code: str

@router.get("/demo-totp")
def demo_totp():
    return {"current_code": pyotp.TOTP(TOTP_SECRET).now()}

@router.post("/login")
def login(body: LoginReq, request: Request, response: Response):
    email, now = body.email.lower().strip(), time.time()
    if HARDENED_MODE:
        recent = [t for t in FAILED_ATTEMPTS.get(email, []) if now - t < 60]
        FAILED_ATTEMPTS[email] = recent
        if len(recent) >= 5:
            raise HTTPException(status_code=429, detail="Too many attempts", headers={"Retry-After": "60"})
    user = USERS.get(email)
    if not user:
        if HARDENED_MODE:
            ph.verify(body.password, DUMMY_HASH)
            FAILED_ATTEMPTS.setdefault(email, []).append(now)
            raise HTTPException(status_code=401, detail="Invalid credentials")
        raise HTTPException(status_code=401, detail="User does not exist")
    if not ph.verify(body.password, user["password_hash"]):
        FAILED_ATTEMPTS.setdefault(email, []).append(now)
        raise HTTPException(status_code=401, detail="Invalid credentials" if HARDENED_MODE else "Wrong password")
    existing = request.cookies.get("fl_session")
    sid = existing if (existing and not HARDENED_MODE) else (secrets.token_urlsafe(32) if HARDENED_MODE else f"sess-{int(now)}-analyst")
    SESSIONS[sid] = {"email": email, "role": user["role"], "tenant_id": user["tenant_id"], "mfa_verified": False}
    if HARDENED_MODE:
        response.set_cookie("__Host-fl_session", sid, httponly=True, secure=True, samesite="lax", path="/")
    else:
        response.set_cookie("fl_session", sid, path="/")
    return {"status": "mfa_required", "hardened_mode": HARDENED_MODE}

@router.post("/mfa/verify")
def verify_mfa(body: MfaReq, request: Request, response: Response):
    cname = "__Host-fl_session" if HARDENED_MODE else "fl_session"
    sid = request.cookies.get(cname, "")
    sess = SESSIONS.get(sid)
    if not sess:
        raise HTTPException(status_code=401, detail="No active session")
    if not pyotp.TOTP(USERS[sess["email"]]["totp_secret"]).verify(body.code, valid_window=1):
        raise HTTPException(status_code=401, detail="Invalid TOTP code")
    if HARDENED_MODE:
        key = (sess["email"], body.code)
        if key in USED_OTPS:
            raise HTTPException(status_code=401, detail="TOTP code already used")
        USED_OTPS.add(key)
        del SESSIONS[sid]
        new_sid = secrets.token_urlsafe(32)
        SESSIONS[new_sid] = {**sess, "mfa_verified": True}
        response.set_cookie("__Host-fl_session", new_sid, httponly=True, secure=True, samesite="lax", path="/")
    else:
        sess["mfa_verified"] = True
    return {"status": "authenticated", "email": sess["email"]}

@router.get("/me")
def me(request: Request):
    cname = "__Host-fl_session" if HARDENED_MODE else "fl_session"
    sess = SESSIONS.get(request.cookies.get(cname, ""))
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthenticated")
    if HARDENED_MODE and not sess["mfa_verified"]:
        raise HTTPException(status_code=403, detail="MFA verification required")
    return sess