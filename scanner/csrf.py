import requests
from bs4 import BeautifulSoup


def test_csrf(url, forms=None):
    """
    Check if forms have CSRF protection.
    Returns a list of findings.
    """
    findings = []
    
    if not forms:
        try:
            response = requests.get(url, timeout=10, headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                )
            })
            soup = BeautifulSoup(response.text, "html.parser")
            forms = soup.find_all("form")
        except Exception:
            return []
    
    csrf_indicators = [
        "csrf",
        "xsrf",
        "token",
        "_token",
        "authenticity",
        "nonce",
        "verify",
        "request_token",
        "form_token",
        "anti_csrf",
        "antiforgery",
        "__requestverificationtoken",
    ]
    
    for form in forms:
        has_csrf = False
        form_method = form.get("method", "GET").upper()
        
        # Only check POST forms (GET forms don't need CSRF typically)
        if form_method != "POST":
            continue
        
        # Check for CSRF token in inputs
        inputs = form.find_all("input")
        for input_tag in inputs:
            input_name = input_tag.get("name", "").lower()
            input_type = input_tag.get("type", "").lower()
            
            for indicator in csrf_indicators:
                if indicator in input_name:
                    has_csrf = True
                    break
            
            # Check for hidden token fields
            if input_type == "hidden" and (input_name.endswith("token") or input_name.endswith("_token")):
                has_csrf = True
                break
        
        if not has_csrf:
            action = form.get("action", url)
            findings.append({
                "severity": "Medium",
                "issue": f"Form at {action} lacks CSRF protection token",
                "url": url,
                "type": "csrf"
            })
    
    # Check for SameSite cookie attribute as CSRF mitigation
    try:
        response = requests.get(url, timeout=10, headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        })
        
        cookies = response.cookies
        for cookie in cookies:
            if not cookie.has_nonstandard_attr("SameSite"):
                findings.append({
                    "severity": "Low",
                    "issue": f"Cookie '{cookie.name}' missing SameSite attribute (CSRF mitigation)",
                    "url": url,
                    "type": "csrf"
                })
                break
    except Exception:
        pass
    
    return findings