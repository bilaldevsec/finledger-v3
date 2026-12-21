import base64
import hashlib
import hmac
import os
import secrets
import time
from typing import Dict

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1/oauth", tags=["oauth"])
HARDENED_MODE = os.getenv("HARDENED_MODE", "false").lower() == "true"

ISSUER = "https://api.finledger.local"
AUDIENCE = "finledger-api"
KEY_ID = "fl-rsa-2026-01"

# Generate an ephemeral 2048-bit RSA keypair for the lab
_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUBLIC_KEY = _PRIVATE_KEY.public_key()
_JWK = jwt.algorithms.RSAAlgorithm.to_jwk(_PUBLIC_KEY, as_dict=True)
_JWK.update({"kid": KEY_ID, "alg": "RS256", "use": "sig"})

AUTH_CODES: Dict[str, dict] = {}
USED_CODES = set()
BFF_SESSIONS: Dict[str, str] = {}


class TokenRequest(BaseModel):
    code: str
    code_verifier: str = ""


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _mint_rs256_jwt(sub: str, role: str, tenant_id: str) -> str:
    now = int(time.time())
    payload = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": sub,
        "role": role,
        "tenant_id": tenant_id,
        "iat": now,
        "exp": now + 300,
    }
    return jwt.encode(payload, _PRIVATE_KEY, algorithm="RS256", headers={"kid": KEY_ID})


@router.get("/.well-known/jwks.json")
def jwks():
    return {"keys": [_JWK]}


@router.post("/authorize")
def authorize(code_challenge: str = "", code_challenge_method: str = "S256"):
    if HARDENED_MODE:
        if code_challenge_method != "S256" or len(code_challenge) < 43:
            raise HTTPException(
                status_code=400,
                detail="OAuth 2.1 requires PKCE with code_challenge_method=S256",
            )
    code = secrets.token_urlsafe(24)
    AUTH_CODES[code] = {
        "sub": "analyst@finledger.local",
        "role": "analyst",
        "tenant_id": "tenant-alpha",
        "code_challenge": code_challenge,
        "method": code_challenge_method,
    }
    return {"code": code, "state": "ok"}


@router.post("/token")
def token(body: TokenRequest, response: Response):
    if body.code in USED_CODES:
        if HARDENED_MODE:
            raise HTTPException(status_code=400, detail="Authorization code already used")
    record = AUTH_CODES.get(body.code)
    if not record:
        raise HTTPException(status_code=400, detail="Invalid authorization code")

    if HARDENED_MODE:
        if not body.code_verifier or not hmac.compare_digest(
            _s256(body.code_verifier), record["code_challenge"]
        ):
            raise HTTPException(status_code=400, detail="PKCE verification failed")

    USED_CODES.add(body.code)
    if HARDENED_MODE:
        AUTH_CODES.pop(body.code, None)

    access_token = _mint_rs256_jwt(record["sub"], record["role"], record["tenant_id"])

    if HARDENED_MODE:
        # BFF Cookie Bridge: keep JWT server-side; browser only gets an opaque HttpOnly cookie
        bff_id = secrets.token_urlsafe(32)
        BFF_SESSIONS[bff_id] = access_token
        response.set_cookie(
            "__Host-fl_bff",
            bff_id,
            httponly=True,
            secure=True,
            samesite="lax",
            path="/",
        )
        return {"status": "authenticated", "token_delivery": "bff_cookie"}

    # Vulnerable mode: leak raw JWT in JSON body (easily stolen via XSS from localStorage)
    return {"status": "authenticated", "access_token": access_token, "token_type": "Bearer"}


@router.get("/userinfo")
def userinfo(request: Request):
    raw_token = None
    bff_id = request.cookies.get("__Host-fl_bff")
    if bff_id and bff_id in BFF_SESSIONS:
        raw_token = BFF_SESSIONS[bff_id]
    else:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header.removeprefix("Bearer ").strip()

    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing token")

    if HARDENED_MODE:
        try:
            claims = jwt.decode(
                raw_token,
                _PUBLIC_KEY,
                algorithms=["RS256"],
                issuer=ISSUER,
                audience=AUDIENCE,
            )
            return {"sub": claims["sub"], "role": claims["role"], "tenant_id": claims["tenant_id"]}
        except jwt.PyJWTError as exc:
            raise HTTPException(status_code=401, detail=f"Invalid JWT: {exc}")

    # Vulnerable mode: disables signature & claim verification (trusts alg:none or wrong aud/iss)
    claims = jwt.decode(raw_token, options={"verify_signature": False})
    return {"sub": claims.get("sub"), "role": claims.get("role"), "tenant_id": claims.get("tenant_id")}