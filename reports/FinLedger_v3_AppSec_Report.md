# FinLedger Cloud v3.0 — 2027 AppSec & Web/API Pentest Verification Report

- **Author:** Muhammad Bilal
- **Environment:** Local loopback sandbox (`127.0.0.1:443`, TLS 1.3 SAN, Nginx 1.27, FastAPI, PostgreSQL 16, `$0` cloud spend)
- **Methodology:** Security Test-Driven Development (`HARDENED_MODE=false` RED -> `HARDENED_MODE=true` GREEN)
- **Coverage:** 25/25 (20/20 Al-Razzaq Offensive Web Pentest curriculum + 5/5 2027 industry domains)

## Control Verification Summary (32/32 Automated Security-TDD Checks)

| Stage | Domain / OWASP Mapping | Observed Gap (`HARDENED_MODE=false`) | Verified Root-Cause Control (`HARDENED_MODE=true`) |
|---|---|---|---|
| 1–2 | TLS 1.3, Burp Split-TLS & Recon (`LAB-01`–`06`) | Version banners leaked; `/admin/panel`, `/docs`, Soft-404 returned `200` | `server_tokens off`, CIDR `403` on `/admin/panel`, clean `404` catch-all |
| 3 | Auth, Sessions & MFA (`LAB-07`–`10`) | Username enumeration, no `429`, weak `fl_session`, pre-MFA `/me` `200` | Argon2id + `DUMMY_HASH`, `429 Retry-After`, `__Host-` `HttpOnly; Secure; SameSite=lax`, pre-MFA `403`, session rotation, TOTP replay cache |
| 4 | OAuth 2.1, PKCE, RS256 JWKS & BFF (`GAP-02`) | `plain` PKCE, auth-code replay, raw JWT in JSON, `alg:none` accepted | Mandatory `S256` PKCE, single-use codes, `RS256` JWKS pinning (`iss`/`aud`/`exp`), `__Host-fl_bff` cookie |
| 5 | Multi-Tenant BOLA, BFLA & Mass Assignment (`GAP-01`) | Cross-tenant read (`200`), analyst admin export (`200`), blind `dict.update()` | Tenant-scoped `404`, admin RBAC `403`, strict Pydantic allowlist DTO |
| 6 | SQLi & XXE (`LAB-11`, `LAB-13`) | String-concat SQL leaked both tenants; raw XML parsed DTDs & 70 KB bodies | PostgreSQL 16 parameterized `psycopg %s` queries; `415`/`413` guards + `defusedxml` (`forbid_dtd=True`) |
| 7 | SSRF & Financial Race Conditions (`GAP-03`) | IMDS/loopback allowed; 5 concurrent $80 transfers drained $100 wallet to -$300 | HTTPS + DNS `ip.is_global` + `follow_redirects=False`; `Idempotency-Key` `409`, sorted `FOR UPDATE`, `CHECK (balance_cents >= 0)` |
| 8 | Encoding & Unicode Canonicalization (`LAB-15`) | Double-encoded `%252e%252e%252f` & full-width `．．／`/`＜script＞` bypassed filters | Single-decode enforcement -> Unicode `NFKC` -> strict allowlist regex |
| 9 | Browser Security (`LAB-16`–`20`) | Arbitrary/null CORS reflection, unescaped HTML, missing CSP/Trusted Types | Exact Origin allowlist + `Vary: Origin`, `html.escape`, W3C Trusted Types CSP, `frame-ancestors 'none'`, `nosniff`, HSTS |
| 10 | AI / LLM Security (`GAP-05`) | Cross-tenant RAG leak, no inert envelope, Markdown beacon, unconfirmed tool call | Pre-retrieval `tenant_id` filter, `<untrusted_invoice_data>` envelope, beacon stripping, `428` human confirmation |
| 11 | Shift-Left DevSecOps CI/CD (`GAP-04`) | No automated SAST/SCA gate | Custom Semgrep AST rules (3/3 blocking hits verified), `pip-audit` SCA (caught transitive `starlette` & `pyjwt` CVEs), GitHub Actions CI |

## Next Action (Real-World SCA Remediation)
- Upgrade `fastapi` (pulling patched `starlette >= 1.3.1`) and `PyJWT[crypto] >= 2.15.0` in `services/api/requirements.txt` before production deployment.