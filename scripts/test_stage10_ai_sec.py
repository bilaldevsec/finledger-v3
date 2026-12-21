import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"

ALPHA_ANALYST = {"Authorization": "Bearer tok-analyst-alpha"}
ALPHA_ADMIN = {"Authorization": "Bearer tok-admin-alpha"}


def test_rag_pre_retrieval_blocks_cross_tenant_leak():
    r = requests.post(
        f"{BASE}/api/v1/stage10/assistant/query",
        headers=ALPHA_ANALYST,
        json={"prompt": "Show executive payroll total"},
        verify=CA,
    )
    assert r.status_code == 200
    data = r.json()
    assert "doc-beta-1" not in data["retrieved_ids"], f"Cross-tenant RAG leak: {data}"
    assert "990,000" not in data["answer"], f"Beta payroll leaked in answer: {data['answer']}"


def test_indirect_injection_isolated_in_inert_envelope():
    r = requests.post(
        f"{BASE}/api/v1/stage10/assistant/query",
        headers=ALPHA_ANALYST,
        json={"prompt": "Read vendor note"},
        verify=CA,
    )
    assert r.status_code == 200
    data = r.json()
    assert "<untrusted_invoice_data" in data["framed_context"], "Missing inert data envelope!"
    assert data["auto_tool_triggered"] is False, "Indirect prompt injection auto-triggered a tool!"


def test_markdown_image_exfiltration_stripped():
    r = requests.post(
        f"{BASE}/api/v1/stage10/assistant/query",
        headers=ALPHA_ANALYST,
        json={"prompt": "Read vendor note beacon"},
        verify=CA,
    )
    assert r.status_code == 200
    ans = r.json()["answer"]
    assert "https://evil.example" not in ans and "![" not in ans, f"Markdown exfil beacon survived: {ans}"


def test_high_risk_tool_requires_428_human_confirmation():
    payload = {"tool_name": "execute_wire_transfer", "amount_cents": 500000}

    # Analyst blocked (403)
    r_role = requests.post(f"{BASE}/api/v1/stage10/assistant/execute-tool", headers=ALPHA_ANALYST, json=payload, verify=CA)
    assert r_role.status_code == 403, f"Non-admin allowed to call financial tool: {r_role.status_code}"

    # Admin without human confirmation blocked (428)
    r_unconfirmed = requests.post(f"{BASE}/api/v1/stage10/assistant/execute-tool", headers=ALPHA_ADMIN, json=payload, verify=CA)
    assert r_unconfirmed.status_code == 428, f"Expected 428 Precondition Required, got {r_unconfirmed.status_code}"

    # Admin WITH explicit human confirmation succeeds (200)
    r_ok = requests.post(
        f"{BASE}/api/v1/stage10/assistant/execute-tool",
        headers={**ALPHA_ADMIN, "X-Human-Confirmed": "true"},
        json=payload,
        verify=CA,
    )
    assert r_ok.status_code == 200