import os
import re
import unicodedata
from urllib.parse import unquote

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1/stage8", tags=["encoding"])
HARDENED_MODE = os.getenv("HARDENED_MODE", "false").lower() == "true"

SAFE_RECEIPT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\.pdf$")
SAFE_MEMO_RE = re.compile(r"^[A-Za-z0-9 .,:#/_-]{1,200}$")


class MemoReq(BaseModel):
    memo: str


@router.get("/receipts")
def get_receipt(filename: str):
    if HARDENED_MODE:
        # 1. FastAPI already decoded once; any further change means double-encoding
        if unquote(filename) != filename:
            raise HTTPException(status_code=400, detail="Double-encoded filename rejected")

        # 2. Collapse Unicode full-width / compatibility homoglyphs (e.g. ．．／ -> ../)
        canonical = unicodedata.normalize("NFKC", filename)

        # 3. Strict allowlist (blocks .., /, \, null bytes, and unexpected extensions)
        if not SAFE_RECEIPT_RE.fullmatch(canonical):
            raise HTTPException(status_code=400, detail="Filename failed strict allowlist")

        return {"status": "ok", "resolved_file": f"/var/finledger/receipts/{canonical}"}

    # Vulnerable mode: naive ASCII blacklist BEFORE a second decode and WITHOUT NFKC
    if ".." in filename or "/" in filename:
        raise HTTPException(status_code=400, detail="Blocked by naive blacklist")
    decoded = unquote(filename)
    return {"status": "ok", "resolved_file": f"/var/finledger/receipts/{decoded}"}


@router.post("/memo-check")
def check_memo(body: MemoReq):
    if HARDENED_MODE:
        canonical = unicodedata.normalize("NFKC", body.memo)
        if not SAFE_MEMO_RE.fullmatch(canonical):
            raise HTTPException(status_code=400, detail="Memo contains disallowed characters after NFKC")
        return {"accepted": True, "canonical_memo": canonical}

    # Vulnerable mode: checks raw ASCII '<' without NFKC normalization
    if "<" in body.memo or ">" in body.memo:
        raise HTTPException(status_code=400, detail="HTML brackets blocked")
    return {"accepted": True, "canonical_memo": body.memo}