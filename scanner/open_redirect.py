import requests
from urllib.parse import parse_qs, urlparse, urlencode


OPEN_REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "https://evil.com/",
    "https://evil.com?redirect=",
    "https:evil.com",
    "https://evil.com/@example.com",
    "https://evil.com%2f@example.com",
    "https://evil.com%2f%2fexample.com",
    "https://evil.com%252fexample.com",
    "https://evil.com%252f%252fexample.com",
    "https://evil.com%2e%2e%2fexample.com",
    "https://evil.com%252e%252e%252fexample.com",
]


def test_open_redirect(url):
    """
    Test URL parameters for open redirect vulnerabilities.
    Returns a list of findings.
    """
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    
    if not params:
        return findings
    
    redirect_params = [
        "url", "redirect", "redirect_to", "redirect_url",
        "return", "return_to", "return_url", "next",
        "target", "link", "goto", "dest", "destination",
        "redir", "return_path", "continue", "forward",
        "callback", "auth", "start", "returnTo",
    ]
    
    for param_name in params:
        if param_name.lower() not in redirect_params:
            continue
            
        for payload in OPEN_REDIRECT_PAYLOADS:
            test_params = dict(params)
            test_params[param_name] = payload
            
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"
            
            try:
                response = requests.get(
                    test_url,
                    timeout=10,
                    allow_redirects=False,
                    headers={
                        "User-Agent": (
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/120.0.0.0 Safari/537.36"
                        )
                    }
                )
                
                # Check for actual redirect to evil.com
                location = response.headers.get("Location", "")
                if "evil.com" in location:
                    findings.append({
                        "severity": "High",
                        "issue": f"Open redirect vulnerability in parameter '{param_name}' - redirects to: {location}",
                        "url": url,
                        "type": "open_redirect"
                    })
                    break
                    
            except Exception:
                pass
    
    return findings