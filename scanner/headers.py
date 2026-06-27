import requests


def analyze_headers(url):
    """Analyze security headers and report missing ones."""
    findings = []

    severity_map = {
        "Content-Security-Policy": "High",
        "X-Frame-Options": "Medium",
        "Strict-Transport-Security": "High",
        "X-Content-Type-Options": "Medium",
        "Referrer-Policy": "Low",
        "Permissions-Policy": "Low",
        "Cross-Origin-Opener-Policy": "Low",
        "Cross-Origin-Embedder-Policy": "Low",
        "Cross-Origin-Resource-Policy": "Low",
    }

    try:
        response = requests.get(url, timeout=10, headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        })
    except Exception:
        return []

    headers_lower = {k.lower(): v for k, v in response.headers.items()}

    for header, severity in severity_map.items():
        if header.lower() not in headers_lower:
            findings.append({
                "severity": severity,
                "issue": f"Missing {header} header",
                "url": url,
                "type": "header"
            })

    # Check for insecure server header disclosure
    if "server" in headers_lower:
        server = headers_lower["server"]
        if server and len(server) > 0:
            findings.append({
                "severity": "Low",
                "issue": f"Server header discloses technology: {server}",
                "url": url,
                "type": "info_disclosure"
            })

    # Check for X-Powered-By
    if "x-powered-by" in headers_lower:
        findings.append({
            "severity": "Low",
            "issue": f"X-Powered-By header discloses: {headers_lower['x-powered-by']}",
            "url": url,
            "type": "info_disclosure"
        })

    # Check for insecure X-Frame-Options value
    if "x-frame-options" in headers_lower:
        xfo = headers_lower["x-frame-options"].lower()
        if xfo not in ["deny", "sameorigin"]:
            findings.append({
                "severity": "Medium",
                "issue": f"X-Frame-Options has weak value: {xfo}",
                "url": url,
                "type": "header"
            })

    return findings


def analyze_cookies(url):
    """Analyze cookie security attributes."""
    findings = []

    try:
        response = requests.get(url, timeout=10, headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        })
    except Exception:
        return []

    cookies = response.cookies

    for cookie in cookies:
        cookie_name = cookie.name
        
        if not cookie.secure:
            findings.append({
                "severity": "Medium",
                "issue": f"Cookie '{cookie_name}' missing Secure flag",
                "url": url,
                "type": "cookie"
            })
        
        if not cookie.has_nonstandard_attr("HttpOnly"):
            findings.append({
                "severity": "Medium",
                "issue": f"Cookie '{cookie_name}' missing HttpOnly flag",
                "url": url,
                "type": "cookie"
            })
        
        if not cookie.has_nonstandard_attr("SameSite"):
            findings.append({
                "severity": "Low",
                "issue": f"Cookie '{cookie_name}' missing SameSite attribute",
                "url": url,
                "type": "cookie"
            })

    return findings


def analyze_cors(url):
    """Check for CORS misconfigurations."""
    findings = []

    try:
        # Test with a malicious origin
        response = requests.get(url, timeout=10, headers={
            "Origin": "https://evil.com",
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        })
    except Exception:
        return []

    acao = response.headers.get("Access-Control-Allow-Origin", "")
    acac = response.headers.get("Access-Control-Allow-Credentials", "")

    if acao == "*":
        findings.append({
            "severity": "Medium",
            "issue": "CORS allows any origin (Access-Control-Allow-Origin: *)",
            "url": url,
            "type": "cors"
        })
    elif acao == "https://evil.com":
        findings.append({
            "severity": "High",
            "issue": "CORS reflects arbitrary origin - potential misconfiguration",
            "url": url,
            "type": "cors"
        })
        if acac.lower() == "true":
            findings.append({
                "severity": "High",
                "issue": "CORS allows credentials with reflected origin - CRITICAL",
                "url": url,
                "type": "cors"
            })

    return findings