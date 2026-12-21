import requests

BASE = "https://api.finledger.local"
CA = "infra/nginx/certs/finledger.crt"
PATHS = ["/robots.txt", "/admin/panel", "/docs", "/openapi.json", "/api/v1/health", "/does-not-exist-404"]

r_root = requests.get(f"{BASE}/api/v1/health", verify=CA, timeout=5)
print("Headers leaked -> Server:", r_root.headers.get("Server"), "| X-Powered-By:", r_root.headers.get("X-Powered-By"))
print("-" * 60)

for p in PATHS:
    r = requests.get(f"{BASE}{p}", verify=CA, timeout=5)
    print(f"{p:22s} -> HTTP {r.status_code} ({len(r.text)} bytes)")
