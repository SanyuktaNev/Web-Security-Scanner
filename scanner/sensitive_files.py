import requests
from urllib.parse import urljoin


SENSITIVE_PATHS = [
    ".env",
    ".env.local",
    ".git/config",
    ".git/HEAD",
    ".svn/entries",
    ".hg/store/00changelog.i",
    "config.php",
    "config.ini",
    "config.json",
    "wp-config.php",
    "wp-config.bak",
    "database.yml",
    "settings.py",
    "settings.json",
    "credentials.json",
    "secrets.json",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    ".htpasswd",
    ".htaccess",
    "robots.txt",
    "sitemap.xml",
    "phpinfo.php",
    "info.php",
    "test.php",
    "admin/",
    "administrator/",
    "phpmyadmin/",
    "server-status",
    "server-info",
    "actuator/",
    "actuator/env",
    "api/swagger.json",
    "swagger.json",
    "swagger-ui.html",
    "graphql",
    ".DS_Store",
    "backup.zip",
    "backup.tar.gz",
    "backup.sql",
    "dump.sql",
    "database.sql",
    "error.log",
    "access.log",
    "Dockerfile",
    "docker-compose.yml",
    "composer.lock",
    "package.json",
    "requirements.txt",
    "Procfile",
    "README.md",
    "vendor/autoload.php",
]


def check_sensitive_files(url):
    """
    Check for exposed sensitive files and directories.
    Returns a list of findings.
    """
    findings = []
    
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
    }
    
    for path in SENSITIVE_PATHS:
        test_url = urljoin(url, path)
        
        try:
            response = requests.get(
                test_url,
                timeout=10,
                headers=headers,
                allow_redirects=False
            )
            
            if response.status_code == 200:
                content_type = response.headers.get("Content-Type", "").lower()
                content_length = len(response.content)
                
                # Skip if it's a redirect or error page
                if content_length < 100:
                    continue
                
                # Determine severity based on the file type
                severity = "Medium"
                if any(x in path for x in [".env", "config", "wp-config", "credentials", "secrets"]):
                    severity = "High"
                elif any(x in path for x in ["id_rsa", "id_dsa", "id_ecdsa", ".htpasswd"]):
                    severity = "Critical"
                elif any(x in path for x in [".git", ".svn", ".hg"]):
                    severity = "High"
                elif any(x in path for x in ["backup", "dump", "database"]):
                    severity = "High"
                elif any(x in path for x in ["phpinfo", "server-status", "actuator"]):
                    severity = "Medium"
                
                # Check if it's actually the file and not a custom 404 page
                if "not found" in response.text.lower() and content_length < 5000:
                    continue
                if "404" in response.text.lower() and content_length < 5000:
                    continue
                
                findings.append({
                    "severity": severity,
                    "issue": f"Potentially exposed sensitive file/directory: {path}",
                    "url": test_url,
                    "type": "sensitive_file"
                })
                
        except requests.exceptions.RequestException:
            pass
        except Exception:
            pass
    
    return findings