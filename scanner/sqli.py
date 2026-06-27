import requests
from urllib.parse import urljoin, parse_qs, urlparse, urlencode
import time


SQLI_PAYLOADS = [
    "'",
    "''",
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR '1'='1' #",
    "' OR 1=1 --",
    "' OR 1=1 #",
    "1' AND 1=1 --",
    "1' AND 1=2 --",
    "1' OR '1'='1",
    "1' AND 1=1",
    "1' AND 1=2",
    "' UNION SELECT NULL --",
    "' UNION SELECT NULL, NULL --",
    "' UNION SELECT NULL, NULL, NULL --",
    "1; DROP TABLE users --",
    "1'; WAITFOR DELAY '0:0:5' --",
    "1'; SELECT pg_sleep(5) --",
    "1'; SELECT SLEEP(5) --",
]

SQLI_ERRORS = [
    "sql syntax",
    "syntax error",
    "mysql_fetch",
    "mysqli_",
    "pg_query",
    "ORA-",
    "Oracle error",
    "Microsoft OLE DB Provider",
    "ODBC SQL Server Driver",
    "SQLServer JDBC Driver",
    "SqlException",
    "SQLite3::",
    "sqlite_query",
    "PostgreSQL query failed",
    "Warning: mysql",
    "Warning: pg_",
    "unterminated quoted string",
    "quoted string not properly terminated",
    "You have an error in your SQL syntax",
    "supplied argument is not a valid MySQL",
    "mysql_num_rows()",
    "mysql_result()",
    "pg_exec()",
    "mssql_query()",
    "ODBC Driver",
    "SQLSTATE",
    "Driver\\SQL",
    "SQL command not properly ended",
    "unexpected end of SQL command",
    "Incorrect syntax near",
    "Unclosed quotation mark",
    "A fatal error occurred",
    "MySQL Error",
    "PSQLException",
    "PLS-",
    "ORA-00933",
    "ORA-01756",
    "SQLITE_ERROR",
    "SQLITE_MISUSE",
    "database error",
    "DB2 SQL",
    "Sybase message",
    "Dynamic SQL Error",
    "Could not find server",
    "Invalid object name",
    "Column count doesn't match",
    "Division by zero in",
]


def test_sql_injection(url, forms=None):
    """
    Test URL parameters and forms for SQL injection vulnerabilities.
    Returns a list of findings.
    """
    findings = []
    
    # Test URL parameters
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    
    if params:
        for param_name in params:
            for payload in SQLI_PAYLOADS:
                test_params = dict(params)
                test_params[param_name] = payload
                
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"
                
                try:
                    response = requests.get(test_url, timeout=10, headers={
                        "User-Agent": (
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/120.0.0.0 Safari/537.36"
                        )
                    })
                    
                    response_text = response.text.lower()
                    
                    for error in SQLI_ERRORS:
                        if error.lower() in response_text:
                            findings.append({
                                "severity": "High",
                                "issue": f"SQL Injection vulnerability detected in parameter '{param_name}' with payload: {payload}",
                                "url": url,
                                "type": "sqli"
                            })
                            break
                    
                    # Time-based detection
                    if "sleep" in payload.lower() or "delay" in payload.lower() or "pg_sleep" in payload.lower():
                        start_time = time.time()
                        response = requests.get(test_url, timeout=15, headers={
                            "User-Agent": (
                                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                "AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/120.0.0.0 Safari/537.36"
                            )
                        })
                        elapsed = time.time() - start_time
                        if elapsed > 4:
                            findings.append({
                                "severity": "High",
                                "issue": f"Time-based SQL Injection detected in parameter '{param_name}' with payload: {payload}",
                                "url": url,
                                "type": "sqli"
                            })
                            
                except requests.exceptions.Timeout:
                    if "sleep" in payload.lower() or "delay" in payload.lower():
                        findings.append({
                            "severity": "High",
                            "issue": f"Time-based SQL Injection detected (timeout) in parameter '{param_name}' with payload: {payload}",
                            "url": url,
                            "type": "sqli"
                        })
                except Exception:
                    pass
    
    # Test forms if provided
    if forms:
        from .forms import extract_form_details, build_form_data
        
        for form in forms:
            form_details = extract_form_details(form, url)
            
            for payload in SQLI_PAYLOADS:
                data = build_form_data(form_details, payload)
                
                try:
                    if form_details["method"] == "POST":
                        response = requests.post(
                            form_details["action"],
                            data=data,
                            timeout=10,
                            headers={
                                "User-Agent": (
                                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                                    "Chrome/120.0.0.0 Safari/537.36"
                                )
                            }
                        )
                    else:
                        response = requests.get(
                            form_details["action"],
                            params=data,
                            timeout=10,
                            headers={
                                "User-Agent": (
                                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                                    "Chrome/120.0.0.0 Safari/537.36"
                                )
                            }
                        )
                    
                    response_text = response.text.lower()
                    
                    for error in SQLI_ERRORS:
                        if error.lower() in response_text:
                            findings.append({
                                "severity": "High",
                                "issue": f"SQL Injection in form at {form_details['action']} - payload: {payload}",
                                "url": url,
                                "type": "sqli"
                            })
                            break
                            
                except Exception:
                    pass
    
    return findings