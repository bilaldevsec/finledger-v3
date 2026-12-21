# FinLedger Cloud v3.0 — Full-Stack AppSec & Web/API Security Engineering Lab

**FinLedger Cloud v3.0** is a local, zero-cost (`$0`) B2B FinTech security engineering platform built using **Security Test-Driven Development (Security-TDD)**. Every control is proven twice against a live Dockerized stack (Nginx TLS 1.3 + FastAPI + PostgreSQL 16):

1. **`HARDENED_MODE=false` (RED):** Automated `pytest` security assertions fail, demonstrating the exact missing control.
2. **`HARDENED_MODE=true` (GREEN):** Root-cause fixes flip all **32/32** automated security tests green (`32 passed in 2.06s`), backed by custom **Semgrep SAST** rules and **pip-audit SCA**.

> **Scope & Ethics:** Designed strictly as an authorized `127.0.0.1` loopback security engineering and defensive verification lab.

---

## Architecture

```mermaid
flowchart LR
    Client["Client / pytest / Burp Split-TLS"] -->|"HTTPS TLS 1.3 (127.0.0.1:443)"| Edge["Nginx 1.27 Edge Gateway"]
    Edge -->|"Reverse Proxy (Internal Bridge)"| API["FastAPI FinLedger API (8 Modules)"]
    API -->|"Parameterized SQL + FOR UPDATE"| DB["PostgreSQL 16 (Internal Only)"]
    CI["GitHub Actions CI"] -->|"Semgrep SAST + pip-audit SCA + Gitleaks"| API
```

---

## Security Coverage Matrix (OWASP Web, API & LLM Top 10)

| Stage | Security Domain | OWASP Mapping | Verified Controls (`HARDENED_MODE=true`) |
|---|---|---|---|
| **1–2** | TLS 1.3, Split-TLS & Surface Hardening | A05:2021 / ASM | Wildcard SAN TLS 1.3 cert, Burp Split-TLS (AppArmor sandboxed), `server_tokens off`, CIDR `403` on `/admin/panel`, clean `404` catch-all |
| **3** | Authentication, Sessions & MFA | A07:2021 | Argon2id + `DUMMY_HASH` timing shield, `429 Retry-After`, `__Host-` `HttpOnly; Secure; SameSite=lax` cookies, pre-MFA `403` gate, session rotation, single-use TOTP cache |
| **4** | Modern Federated Identity (OAuth 2.1 / JWT) | API2:2023 | Mandatory PKCE `S256`, single-use auth codes, asymmetric `RS256` JWKS (`/.well-known/jwks.json`), algorithm/issuer/audience pinning, BFF `__Host-fl_bff` cookie bridge |
| **5** | Multi-Tenant Authorization | API1 / API3 / API5:2023 | Cross-tenant BOLA blocked with `404`, admin-only BFLA enforced with `403`, Mass Assignment blocked via strict Pydantic allowlist DTO |
| **6** | Injection & XML Parsing | A03:2021 | PostgreSQL 16 parameterized `psycopg %s` queries; XML `415`/`413` guards + `defusedxml` (`forbid_dtd=True`, `forbid_entities=True`) |
| **7** | Cloud SSRF & Financial Race Conditions | A10:2021 / API6:2023 | HTTPS-only + DNS `ip.is_global` check + `follow_redirects=False`; `Idempotency-Key` (`409`), sorted `SELECT ... FOR UPDATE`, DB `CHECK (balance_cents >= 0)` |
| **8** | Input Canonicalization & Encoding | A03:2021 | Single-decode enforcement (blocks `%252e%252e%252f`), Unicode `NFKC` normalization (blocks full-width `．．／` & `＜script＞`), strict allowlist regex |
| **9** | Browser Security & CSP Level 3 | A03 / A05:2021 | Exact Origin CORS allowlist + `Vary: Origin`, `html.escape`, W3C Trusted Types CSP (`require-trusted-types-for 'script'; trusted-types dompurify;`), `frame-ancestors 'none'`, `nosniff`, HSTS |
| **10** | AI / LLM Application Security | LLM01 / LLM05 / LLM06 | Pre-retrieval `tenant_id` RAG isolation, `<untrusted_invoice_data>` inert envelopes, Markdown/URL exfiltration stripping, `428 Precondition Required` human confirmation on financial tools |
| **11–12** | Shift-Left DevSecOps CI/CD & Reporting | A06:2021 | 3 custom Semgrep Python AST rules, `pip-audit` SCA, Gitleaks secret scanning, GitHub Actions CI gate, executive & technical verification report |

---

## Quick Start (Reproduce Locally)

### 1. Prerequisites
- Docker & Docker Compose
- Python 3.12+
- Local `/etc/hosts` entry: `127.0.0.1 api.finledger.local app.finledger.local`
- Local self-signed SAN cert at `infra/nginx/certs/finledger.{crt,key}` (excluded from Git via `.gitignore`)

### 2. Run the Full Security-TDD Suite (`HARDENED_MODE=true`)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install pytest requests semgrep pip-audit

HARDENED_MODE=true docker compose up -d --build && sleep 4
python3 scripts/recon_check_stage02.py
pytest scripts/test_stage*.py -v
```
Expected result: **`32 passed`** in ~2 seconds.

### 3. Run Shift-Left SAST & SCA
```bash
semgrep --config security/semgrep-finledger.yml services/api/
pip-audit -r services/api/requirements.txt
```

### 4. Clean Teardown
```bash
docker compose down -v
```

---

## Repository Structure

```text
finledger-v3/
├── .github/workflows/appsec-ci.yml      # GitHub Actions CI (Gitleaks + Semgrep + pip-audit + Security-TDD)
├── docker-compose.yml                   # Postgres 16 + FastAPI + Nginx TLS 1.3 (127.0.0.1:443)
├── infra/nginx/default.conf             # Hardened edge proxy config
├── security/semgrep-finledger.yml       # Custom Python AST SAST rules
├── services/api/                        # Modular FastAPI endpoints (auth, OIDC/JWT, authz, SQLi/XXE, SSRF/race, encoding, browser, AI)
├── scripts/                             # Recon checker + 8 Security-TDD pytest suites (32 assertions)
├── evidence/                            # Timestamped master verification logs
└── reports/FinLedger_v3_AppSec_Report.md # Executive & technical assessment summary
```

---

## Author
**Muhammad Bilal** — AppSec / DevSecOps / Cloud Security Engineer