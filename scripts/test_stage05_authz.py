import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"

ALPHA_ANALYST = {"Authorization": "Bearer tok-analyst-alpha"}
ALPHA_ADMIN = {"Authorization": "Bearer tok-admin-alpha"}


def test_bola_same_tenant_read_allowed():
    r = requests.get(f"{BASE}/api/v1/authz/invoices/inv-alpha-101", headers=ALPHA_ANALYST, verify=CA)
    assert r.status_code == 200
    assert r.json()["tenant_id"] == "tenant-alpha"


def test_bola_cross_tenant_read_blocked():
    r = requests.get(f"{BASE}/api/v1/authz/invoices/inv-beta-202", headers=ALPHA_ANALYST, verify=CA)
    assert r.status_code == 404, f"BOLA leak! Got {r.status_code}: {r.text}"


def test_bfla_analyst_cannot_export_all():
    r_analyst = requests.post(f"{BASE}/api/v1/authz/admin/export-all", headers=ALPHA_ANALYST, verify=CA)
    assert r_analyst.status_code == 403, f"BFLA leak! Analyst got {r_analyst.status_code}: {r_analyst.text}"

    r_admin = requests.post(f"{BASE}/api/v1/authz/admin/export-all", headers=ALPHA_ADMIN, verify=CA)
    assert r_admin.status_code == 200
    assert all(i["tenant_id"] == "tenant-alpha" for i in r_admin.json()["exported"])


def test_mass_assignment_protected_fields():
    r = requests.patch(
        f"{BASE}/api/v1/authz/invoices/inv-alpha-101",
        headers=ALPHA_ANALYST,
        json={"note": "Updated note", "status": "approved", "tenant_id": "tenant-beta"},
        verify=CA,
    )
    assert r.status_code == 200
    data = r.json()
    assert data["note"] == "Updated note"
    assert data["status"] == "pending", f"Mass assignment overwrote status: {data}"
    assert data["tenant_id"] == "tenant-alpha", f"Mass assignment overwrote tenant_id: {data}"