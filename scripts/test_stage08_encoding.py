import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"


def test_valid_receipt_filename_allowed():
    r = requests.get(f"{BASE}/api/v1/stage8/receipts", params={"filename": "invoice_2026_01.pdf"}, verify=CA)
    assert r.status_code == 200
    assert r.json()["resolved_file"].endswith("/invoice_2026_01.pdf")


def test_double_encoded_traversal_blocked():
    # requests URL-encodes '%' -> '%25', sending double-encoded '%252e%252e%252fsecret.pdf'
    r = requests.get(f"{BASE}/api/v1/stage8/receipts", params={"filename": "%2e%2e%2fsecret.pdf"}, verify=CA)
    assert r.status_code == 400, f"Double-encoded traversal slipped through: {r.status_code} {r.text}"


def test_unicode_fullwidth_traversal_blocked():
    # Full-width dots and slash: '．．／secret.pdf'
    r = requests.get(f"{BASE}/api/v1/stage8/receipts", params={"filename": "\uff0e\uff0e\uff0fsecret.pdf"}, verify=CA)
    assert r.status_code == 400, f"Unicode full-width traversal slipped through: {r.status_code} {r.text}"


def test_unicode_fullwidth_markup_in_memo_blocked():
    # Full-width angle brackets: 'Q4 ＜script＞'
    r = requests.post(
        f"{BASE}/api/v1/stage8/memo-check",
        json={"memo": "Q4 \uff1cscript\uff1e"},
        verify=CA,
    )
    assert r.status_code == 400, f"Full-width markup bypassed filter: {r.status_code} {r.text}"