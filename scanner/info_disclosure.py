import requests
import re


def check_info_disclosure(url):
    """
    Check for information disclosure in page content.
    Returns a list of findings.
    """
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
    
    text = response.text
    
    # Check for email addresses
    emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)
    if emails:
        findings.append({
            "severity": "Low",
            "issue": f"Email addresses exposed on page: {', '.join(set(emails[:3]))}",
            "url": url,
            "type": "info_disclosure"
        })
    
    # Check for API keys
    api_key_patterns = [
        (r'api[_-]?key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9]{16,}', "API key"),
        (r'secret[_-]?key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9]{16,}', "Secret key"),
        (r'auth[_-]?token["\']?\s*[:=]\s*["\']?[a-zA-Z0-9]{16,}', "Auth token"),
        (r'password["\']?\s*[:=]\s*["\']?[^"\']{4,}', "Password"),
        (r'aws_access_key_id["\']?\s*[:=]\s*["\']?AKIA[0-9A-Z]{16}', "AWS Access Key"),
        (r'private[_-]?key', "Private key reference"),
    ]
    
    for pattern, name in api_key_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append({
                "severity": "High",
                "issue": f"Potential {name} exposed in page source",
                "url": url,
                "type": "info_disclosure"
            })
    
    # Check for version numbers in comments
    version_comments = re.findall(r'<!--.*?version\s*[=:]\s*[\d.]+.*?-->', text, re.IGNORECASE | re.DOTALL)
    if version_comments:
        findings.append({
            "severity": "Low",
            "issue": "Version information disclosed in HTML comments",
            "url": url,
            "type": "info_disclosure"
        })
    
    # Check for internal IP addresses
    internal_ips = re.findall(r'\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b', text)
    if internal_ips:
        findings.append({
            "severity": "Medium",
            "issue": f"Internal IP addresses exposed: {', '.join(set(internal_ips[:3]))}",
            "url": url,
            "type": "info_disclosure"
        })
    
    return findings