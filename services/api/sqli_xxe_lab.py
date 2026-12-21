import os
import xml.etree.ElementTree as stdlib_et

import defusedxml.ElementTree as defused_et
from defusedxml.common import DefusedXmlException
from fastapi import APIRouter, HTTPException, Request
import psycopg

router = APIRouter(prefix="/api/v1/data", tags=["data"])
HARDENED_MODE = os.getenv("HARDENED_MODE", "false").lower() == "true"
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://finledger_app:finledger_dev_pw@finledger-db:5432/finledger",
)
MAX_XML_BYTES = 65536
_DB_READY = False


def _get_conn():
    global _DB_READY
    conn = psycopg.connect(DATABASE_URL, autocommit=True)
    if not _DB_READY:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS ledger_vendors (
                    id SERIAL PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    iban_hint TEXT NOT NULL
                )
                """
            )
            cur.execute("SELECT COUNT(*) FROM ledger_vendors")
            if cur.fetchone()[0] == 0:
                cur.executemany(
                    "INSERT INTO ledger_vendors (tenant_id, name, iban_hint) VALUES (%s, %s, %s)",
                    [
                        ("tenant-alpha", "CloudHost", "****4410"),
                        ("tenant-beta", "PayrollCorp", "****8821"),
                    ],
                )
        _DB_READY = True
    return conn


@router.get("/vendors")
def search_vendors(name: str):
    with _get_conn() as conn, conn.cursor() as cur:
        if HARDENED_MODE:
            # Parameterized query: SQL blueprint and user data travel separately
            cur.execute(
                "SELECT id, tenant_id, name, iban_hint FROM ledger_vendors WHERE name = %s",
                (name,),
            )
        else:
            # Vulnerable mode: string interpolation mixes data into SQL grammar
            query = f"SELECT id, tenant_id, name, iban_hint FROM ledger_vendors WHERE name = '{name}'"
            cur.execute(query)
        rows = cur.fetchall()

    return {
        "count": len(rows),
        "vendors": [
            {"id": r[0], "tenant_id": r[1], "name": r[2], "iban_hint": r[3]} for r in rows
        ],
    }


@router.post("/xml-invoice")
async def parse_xml_invoice(request: Request):
    raw = await request.body()
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()

    if HARDENED_MODE:
        if content_type not in {"application/xml", "text/xml"}:
            raise HTTPException(status_code=415, detail="Only application/xml or text/xml accepted")
        if len(raw) > MAX_XML_BYTES:
            raise HTTPException(status_code=413, detail="XML payload exceeds 64 KB limit")
        try:
            root = defused_et.fromstring(
                raw, forbid_dtd=True, forbid_entities=True, forbid_external=True
            )
        except (DefusedXmlException, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Unsafe XML rejected: {exc}")
    else:
        root = stdlib_et.fromstring(raw)

    amount = root.findtext("amount", default="0")
    return {"status": "parsed", "amount": amount, "hardened_mode": HARDENED_MODE}