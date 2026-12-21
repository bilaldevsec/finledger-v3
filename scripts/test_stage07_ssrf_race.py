from concurrent.futures import ThreadPoolExecutor
import uuid
import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"


def test_ssrf_blocks_internal_imds_and_non_https():
    blocked_targets = [
        "http://127.0.0.1:8000/api/v1/health",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://finledger-db:5432/",
        "file:///etc/hostname",
    ]
    for target in blocked_targets:
        r = requests.post(f"{BASE}/api/v1/stage7/webhooks/validate", json={"url": target}, verify=CA)
        assert r.status_code == 400, f"SSRF target NOT blocked ({target}): {r.status_code} {r.text}"


def test_ssrf_allows_https_global_ip_without_redirects():
    r = requests.post(
        f"{BASE}/api/v1/stage7/webhooks/validate",
        json={"url": "https://1.1.1.1/webhook"},
        verify=CA,
    )
    assert r.status_code == 200
    assert r.json()["follow_redirects"] is False, f"Redirects still enabled: {r.json()}"


def test_idempotency_key_blocks_duplicate_transfer():
    requests.post(f"{BASE}/api/v1/stage7/transfers/reset", verify=CA)
    key = f"idem-{uuid.uuid4()}"
    payload = {"from_account": "acct-alpha", "to_account": "acct-beta", "amount_cents": 2000}
    r1 = requests.post(f"{BASE}/api/v1/stage7/transfers", json=payload, headers={"Idempotency-Key": key}, verify=CA)
    assert r1.status_code == 200
    r2 = requests.post(f"{BASE}/api/v1/stage7/transfers", json=payload, headers={"Idempotency-Key": key}, verify=CA)
    assert r2.status_code == 409, f"Duplicate Idempotency-Key was NOT rejected: {r2.status_code}"


def test_concurrent_race_prevents_double_spend():
    requests.post(f"{BASE}/api/v1/stage7/transfers/reset", verify=CA)

    def send_transfer(_):
        return requests.post(
            f"{BASE}/api/v1/stage7/transfers",
            json={"from_account": "acct-alpha", "to_account": "acct-beta", "amount_cents": 8000},
            headers={"Idempotency-Key": f"race-{uuid.uuid4()}"},
            verify=CA,
        ).status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(send_transfer, range(5)))

    bal = requests.get(f"{BASE}/api/v1/stage7/wallets/acct-alpha", verify=CA).json()["balance_cents"]
    assert statuses.count(200) == 1, f"Double-spend occurred! Statuses={statuses}, balance={bal}"
    assert bal == 2000, f"Corrupted balance: expected 2000, got {bal}"