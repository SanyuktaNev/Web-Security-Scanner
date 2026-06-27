import requests
import ssl
import socket
from urllib.parse import urlparse
import datetime


def check_ssl_tls(url):
    """
    Check SSL/TLS configuration for a given URL.
    Returns a list of findings.
    """
    findings = []
    parsed = urlparse(url)
    
    if parsed.scheme != "https":
        findings.append({
            "severity": "High",
            "issue": "Website does not use HTTPS - data transmitted in plaintext",
            "url": url,
            "type": "ssl"
        })
        return findings
    
    hostname = parsed.netloc
    if ":" in hostname:
        hostname = hostname.split(":")[0]
    
    try:
        context = ssl.create_default_context()
        
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
                
                # Check SSL/TLS version
                if version in ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]:
                    findings.append({
                        "severity": "High",
                        "issue": f"Outdated SSL/TLS version detected: {version}",
                        "url": url,
                        "type": "ssl"
                    })
                
                # Check certificate expiration
                if cert and "notAfter" in cert:
                    not_after = cert["notAfter"]
                    expiry_date = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days_until_expiry = (expiry_date - datetime.datetime.utcnow()).days
                    
                    if days_until_expiry < 0:
                        findings.append({
                            "severity": "High",
                            "issue": f"SSL certificate has expired ({abs(days_until_expiry)} days ago)",
                            "url": url,
                            "type": "ssl"
                        })
                    elif days_until_expiry < 30:
                        findings.append({
                            "severity": "Medium",
                            "issue": f"SSL certificate expires in {days_until_expiry} days",
                            "url": url,
                            "type": "ssl"
                        })
                
                # Check for weak cipher
                if cipher:
                    cipher_name = cipher[0]
                    weak_ciphers = ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon"]
                    for weak in weak_ciphers:
                        if weak.lower() in cipher_name.lower():
                            findings.append({
                                "severity": "High",
                                "issue": f"Weak cipher suite detected: {cipher_name}",
                                "url": url,
                                "type": "ssl"
                            })
                            break
                            
    except ssl.SSLError as e:
        error_msg = str(e).lower()
        if "certificate" in error_msg:
            findings.append({
                "severity": "High",
                "issue": f"SSL certificate error: {str(e)}",
                "url": url,
                "type": "ssl"
            })
        elif "handshake" in error_msg:
            findings.append({
                "severity": "High",
                "issue": f"SSL handshake failed: {str(e)}",
                "url": url,
                "type": "ssl"
            })
    except socket.timeout:
        findings.append({
            "severity": "Medium",
            "issue": "SSL connection timed out",
            "url": url,
            "type": "ssl"
        })
    except Exception as e:
        findings.append({
            "severity": "Medium",
            "issue": f"Could not verify SSL/TLS configuration: {str(e)}",
            "url": url,
            "type": "ssl"
        })
    
    # Check for HSTS header
    try:
        response = requests.get(url, timeout=10, headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        })
        
        if "strict-transport-security" not in {k.lower(): v for k, v in response.headers.items()}:
            findings.append({
                "severity": "Medium",
                "issue": "HSTS (HTTP Strict Transport Security) header is missing",
                "url": url,
                "type": "ssl"
            })
    except Exception:
        pass
    
    return findings