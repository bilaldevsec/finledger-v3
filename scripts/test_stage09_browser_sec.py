import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"


def test_cors_blocks_untrusted_and_null_origins():
    for bad_origin in ["https://evil.example", "null"]:
        r = requests.get(f"{BASE}/api/v1/stage9/cors-profile", headers={"Origin": bad_origin}, verify=CA)
        assert r.headers.get("Access-Control-Allow-Origin") is None, (
            f"CORS reflected untrusted origin {bad_origin}: {r.headers.get('Access-Control-Allow-Origin')}"
        )

    r_ok = requests.get(
        f"{BASE}/api/v1/stage9/cors-profile",
        headers={"Origin": "https://app.finledger.local"},
        verify=CA,
    )
    assert r_ok.headers.get("Access-Control-Allow-Origin") == "https://app.finledger.local"
    assert "Origin" in r_ok.headers.get("Vary", "")


def test_html_preview_escapes_markup_tags():
    r = requests.get(
        f"{BASE}/api/v1/stage9/invoice-preview",
        params={"note": '<b>Invoice "Q4"</b>'},
        verify=CA,
    )
    assert r.status_code == 200
    assert "<b>" not in r.text, f"Unescaped HTML reflected: {r.text}"
    assert "&lt;b&gt;Invoice &quot;Q4&quot;&lt;/b&gt;" in r.text


def test_csp_enforces_w3c_trusted_types_and_frame_ancestors():
    r = requests.get(f"{BASE}/api/v1/stage9/invoice-preview", verify=CA)
    csp = r.headers.get("Content-Security-Policy", "")
    assert "require-trusted-types-for 'script'; trusted-types dompurify;" in csp, f"Missing Trusted Types CSP: {csp}"
    assert "frame-ancestors 'none'" in csp, f"Missing clickjacking defense: {csp}"
    assert "object-src 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp


def test_security_headers_nosniff_and_hsts():
    r = requests.get(f"{BASE}/api/v1/stage9/invoice-preview", verify=CA)
    assert r.headers.get("X-Content-Type-Options") == "nosniff", "Missing X-Content-Type-Options: nosniff"
    hsts = r.headers.get("Strict-Transport-Security", "")
    assert "max-age=31536000" in hsts, f"Missing HSTS header: {hsts}"