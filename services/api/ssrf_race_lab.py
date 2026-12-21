import ipaddress
import os
import socket
import time
from urllib.parse import urlparse

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel
import psycopg

router = APIRouter(prefix="/api/v1/stage7", tags=["ssrf-race"])
HARDENED_MODE = os.getenv("HARDENED_MODE", "false").lower() == "true"
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://finledger_app:finledger_dev_pw@finledger-db:5432/finledger",
)
_INIT_DONE = False


class WebhookReq(BaseModel):
    url: str


class TransferReq(BaseModel):
    from_account: str
    to_account: str
    amount_cents: int


def _ensure_tables():
    global _INIT_DONE
    if _INIT_DONE:
        return
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS wallet_accounts (
                account_id TEXT PRIMARY KEY,
                balance_cents BIGINT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS transfer_idempotency (
                idem_key TEXT PRIMARY KEY,
                created_at TIMESTAMPTZ DEFAULT NOW()
            )
            """
        )
        cur.execute("DELETE FROM transfer_idempotency")
        cur.execute(
            """
            INSERT INTO wallet_accounts (account_id, balance_cents)
            VALUES ('acct-alpha', 10000), ('acct-beta', 0)
            ON CONFLICT (account_id) DO UPDATE SET balance_cents = EXCLUDED.balance_cents
            """
        )
        cur.execute("ALTER TABLE wallet_accounts DROP CONSTRAINT IF EXISTS chk_non_negative")
        if HARDENED_MODE:
            cur.execute(
                "ALTER TABLE wallet_accounts ADD CONSTRAINT chk_non_negative CHECK (balance_cents >= 0)"
            )
    _INIT_DONE = True


@router.post("/webhooks/validate")
def validate_webhook(body: WebhookReq):
    parsed = urlparse(body.url)
    if not HARDENED_MODE:
        # Vulnerable mode: accepts any scheme, loopback, IMDS, or internal Docker host
        return {"allowed": True, "url": body.url, "follow_redirects": True}

    if parsed.scheme != "https" or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Only HTTPS URLs with a valid hostname are allowed")

    try:
        addr_info = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Webhook hostname could not be resolved")

    resolved_ips = sorted({info[4][0] for info in addr_info})
    for ip_str in resolved_ips:
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global:
            raise HTTPException(
                status_code=400,
                detail=f"SSRF blocked: non-global IP {ip_str} is not permitted",
            )

    return {
        "allowed": True,
        "url": body.url,
        "resolved_ips": resolved_ips,
        "follow_redirects": False,
    }


@router.post("/transfers/reset")
def reset_wallets():
    _ensure_tables()
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM transfer_idempotency")
        cur.execute("UPDATE wallet_accounts SET balance_cents = 10000 WHERE account_id = 'acct-alpha'")
        cur.execute("UPDATE wallet_accounts SET balance_cents = 0 WHERE account_id = 'acct-beta'")
    return {"status": "reset", "acct-alpha": 10000, "acct-beta": 0}


@router.get("/wallets/{account_id}")
def get_wallet(account_id: str):
    _ensure_tables()
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT balance_cents FROM wallet_accounts WHERE account_id = %s", (account_id,))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Account not found")
    return {"account_id": account_id, "balance_cents": row[0]}


@router.post("/transfers")
def create_transfer(body: TransferReq, idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")):
    _ensure_tables()
    if body.amount_cents <= 0:
        raise HTTPException(status_code=400, detail="Amount must be positive")

    if HARDENED_MODE:
        if not idempotency_key:
            raise HTTPException(status_code=400, detail="Idempotency-Key header is required")

        with psycopg.connect(DATABASE_URL) as conn:
            with conn.cursor() as cur:
                # 1. Idempotency guard (prevents duplicate replay charges)
                cur.execute(
                    "INSERT INTO transfer_idempotency (idem_key) VALUES (%s) ON CONFLICT DO NOTHING RETURNING idem_key",
                    (idempotency_key,),
                )
                if cur.fetchone() is None:
                    raise HTTPException(status_code=409, detail="Duplicate Idempotency-Key")

                # 2. Lock both accounts in deterministic sorted order (stops races & deadlocks)
                lock_order = sorted([body.from_account, body.to_account])
                cur.execute(
                    "SELECT account_id, balance_cents FROM wallet_accounts WHERE account_id = ANY(%s) ORDER BY account_id FOR UPDATE",
                    (lock_order,),
                )
                balances = {r[0]: r[1] for r in cur.fetchall()}
                if balances.get(body.from_account, -1) < body.amount_cents:
                    raise HTTPException(status_code=409, detail="Insufficient funds")

                cur.execute(
                    "UPDATE wallet_accounts SET balance_cents = balance_cents - %s WHERE account_id = %s",
                    (body.amount_cents, body.from_account),
                )
                cur.execute(
                    "UPDATE wallet_accounts SET balance_cents = balance_cents + %s WHERE account_id = %s",
                    (body.amount_cents, body.to_account),
                )
            conn.commit()
        return {"status": "transferred", "amount_cents": body.amount_cents}

    # Vulnerable mode: TOCTOU race (check -> pause -> debit without FOR UPDATE or idempotency)
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT balance_cents FROM wallet_accounts WHERE account_id = %s", (body.from_account,))
        row = cur.fetchone()
        if not row or row[0] < body.amount_cents:
            raise HTTPException(status_code=409, detail="Insufficient funds")
        time.sleep(0.15)  # Simulates audit/network latency inside the TOCTOU window
        cur.execute(
            "UPDATE wallet_accounts SET balance_cents = balance_cents - %s WHERE account_id = %s",
            (body.amount_cents, body.from_account),
        )
        cur.execute(
            "UPDATE wallet_accounts SET balance_cents = balance_cents + %s WHERE account_id = %s",
            (body.amount_cents, body.to_account),
        )
    return {"status": "transferred", "amount_cents": body.amount_cents}