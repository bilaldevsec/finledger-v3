import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"


def test_sqli_parameterized_blocks_tautology():
    # Benign tautology string must be treated as literal data (0 matching rows)
    r = requests.get(f"{BASE}/api/v1/data/vendors", params={"name": "' OR '1'='1"}, verify=CA)
    assert r.status_code == 200
    assert r.json()["count"] == 0, f"SQLi leaked rows! Got: {r.json()}"


def test_xml_rejects_non_xml_content_type_415():
    r = requests.post(
        f"{BASE}/api/v1/data/xml-invoice",
        data="<invoice><amount>100</amount></invoice>",
        headers={"Content-Type": "text/plain"},
        verify=CA,
    )
    assert r.status_code == 415, f"Expected 415, got {r.status_code}"


def test_xml_rejects_oversized_body_413():
    padding = "A" * 70000
    xml = f"<invoice><amount>100</amount><note>{padding}</note></invoice>"
    r = requests.post(
        f"{BASE}/api/v1/data/xml-invoice",
        data=xml,
        headers={"Content-Type": "application/xml"},
        verify=CA,
    )
    assert r.status_code == 413, f"Expected 413, got {r.status_code}"


def test_xml_rejects_dtd_declaration_400():
    # Benign empty DOCTYPE declaration — must be rejected outright
    xml = "<!DOCTYPE invoice []><invoice><amount>100</amount></invoice>"
    r = requests.post(
        f"{BASE}/api/v1/data/xml-invoice",
        data=xml,
        headers={"Content-Type": "application/xml"},
        verify=CA,
    )
    assert r.status_code == 400, f"DTD declaration accepted! Got {r.status_code}: {r.text}"