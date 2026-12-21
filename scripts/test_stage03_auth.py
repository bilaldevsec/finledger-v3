import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"

def test_cookie_armor_flags():
    r = requests.post(f"{BASE}/api/v1/auth/login", json={"email": "analyst@finledger.local", "password": "FinLedger!2026"}, verify=CA)
    sc = r.headers.get("Set-Cookie", "")
    assert "__Host-fl_session=" in sc, f"Missing __Host- prefix: {sc}"
    for flag in ["HttpOnly", "Secure", "SameSite=lax"]:
        assert flag.lower() in sc.lower(), f"Missing {flag}: {sc}"

def test_no_username_enumeration():
    r1 = requests.post(f"{BASE}/api/v1/auth/login", json={"email": "nobody@finledger.local", "password": "x"}, verify=CA)
    r2 = requests.post(f"{BASE}/api/v1/auth/login", json={"email": "analyst@finledger.local", "password": "wrong"}, verify=CA)
    assert r1.json() == r2.json(), f"Enumeration leak: {r1.json()} vs {r2.json()}"

def test_rate_limit_429():
    statuses = [requests.post(f"{BASE}/api/v1/auth/login", json={"email": "admin@finledger.local", "password": "bad"}, verify=CA).status_code for _ in range(6)]
    assert 429 in statuses, f"No 429 observed: {statuses}"

def test_mfa_gate_rotation_and_replay():
    s = requests.Session()
    s.verify = CA
    s.post(f"{BASE}/api/v1/auth/login", json={"email": "analyst@finledger.local", "password": "FinLedger!2026"})
    assert s.get(f"{BASE}/api/v1/auth/me").status_code == 403, "Pre-MFA /me must return 403!"
    pre_sid = list(s.cookies.values())[0]
    code = s.get(f"{BASE}/api/v1/auth/demo-totp").json()["current_code"]
    assert s.post(f"{BASE}/api/v1/auth/mfa/verify", json={"code": code}).status_code == 200
    assert list(s.cookies.values())[0] != pre_sid, "Session ID did NOT rotate after MFA!"
    assert s.post(f"{BASE}/api/v1/auth/mfa/verify", json={"code": code}).status_code == 401, "TOTP replay was NOT blocked!"