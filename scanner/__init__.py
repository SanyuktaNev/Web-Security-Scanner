"""
Web Security Scanner Package
A comprehensive web application vulnerability scanner.
"""

from .crawler import crawl_website
from .forms import get_forms, extract_form_details
from .headers import analyze_headers, analyze_cookies, analyze_cors
from .sqli import test_sql_injection
from .xss import test_xss
from .csrf import test_csrf
from .ssl_tls import check_ssl_tls
from .sensitive_files import check_sensitive_files
from .open_redirect import test_open_redirect
from .info_disclosure import check_info_disclosure
from .report import generate_report, get_summary

__all__ = [
    "crawl_website",
    "get_forms",
    "extract_form_details",
    "analyze_headers",
    "analyze_cookies",
    "analyze_cors",
    "test_sql_injection",
    "test_xss",
    "test_csrf",
    "check_ssl_tls",
    "check_sensitive_files",
    "test_open_redirect",
    "check_info_disclosure",
    "generate_report",
    "get_summary",
]