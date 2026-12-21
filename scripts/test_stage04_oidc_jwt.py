import base64
import hashlib
import json
import secrets
import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"


def _make_pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _b64u(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def test_pkce_s256_required():
    # Downgrade to plain method must be rejected
    r_plain = requests.post(
        f"{BASE}/api/v1/oauth/authorize",
        params={"code_challenge": "plain-secret", "code_challenge_method": "plain"},
        verify=CA,
    )
    assert r_plain.status_code == 400, f"Plain PKCE accepted: {r_plain.status_code}"

    # Wrong verifier must fail token exchange
    _, challenge = _make_pkce()
    code = requests.post(
        f"{BASE}/api/v1/oauth/authorize",
        params={"code_challenge": challenge, "code_challenge_method": "S256"},
        verify=CA,
    ).json()["code"]
    r_bad = requests.post(
        f"{BASE}/api/v1/oauth/token",
        json={"code": code, "code_verifier": "wrong-verifier"},
        verify=CA,
    )
    assert r_bad.status_code == 400, f"Wrong PKCE verifier accepted: {r_bad.status_code}"


def test_auth_code_single_use():
    verifier, challenge = _make_pkce()
    code = requests.post(
        f"{BASE}/api/v1/oauth/authorize",
        params={"code_challenge": challenge, "code_challenge_method": "S256"},
        verify=CA,
    ).json()["code"]
    r1 = requests.post(f"{BASE}/api/v1/oauth/token", json={"code": code, "code_verifier": verifier}, verify=CA)
    assert r1.status_code == 200
    r2 = requests.post(f"{BASE}/api/v1/oauth/token", json={"code": code, "code_verifier": verifier}, verify=CA)
    assert r2.status_code == 400, f"Auth code replay accepted: {r2.status_code}"


def test_bff_cookie_no_token_in_body():
    verifier, challenge = _make_pkce()
    code = requests.post(
        f"{BASE}/api/v1/oauth/authorize",
        params={"code_challenge": challenge, "code_challenge_method": "S256"},
        verify=CA,
    ).json()["code"]
    s = requests.Session()
    s.verify = CA
    r = s.post(f"{BASE}/api/v1/oauth/token", json={"code": code, "code_verifier": verifier})
    assert r.status_code == 200
    assert "access_token" not in r.json(), f"Raw JWT leaked in JSON body: {r.json()}"
    sc = r.headers.get("Set-Cookie", "")
    assert "__Host-fl_bff=" in sc and "httponly" in sc.lower() and "secure" in sc.lower(), f"Weak BFF cookie: {sc}"
    assert s.get(f"{BASE}/api/v1/oauth/userinfo").status_code == 200


def test_jwt_unsigned_alg_none_rejected():
    # Craft an unsigned alg:none token (no cryptographic signature)
    forged = f"{_b64u({'alg': 'none', 'typ': 'JWT'})}.{_b64u({'sub': 'admin@finledger.local', 'role': 'admin', 'tenant_id': 'tenant-alpha'})}."
    r = requests.get(
        f"{BASE}/api/v1/oauth/userinfo",
        headers={"Authorization": f"Bearer {forged}"},
        verify=CA,
    )
    assert r.status_code == 401, f"Unsigned alg:none JWT accepted: {r.status_code} {r.text}"