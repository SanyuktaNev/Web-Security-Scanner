import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urldefrag


def crawl_website(start_url, max_depth=2, max_urls=100):
    """
    Crawl a website starting from start_url up to max_depth.
    Returns a list of discovered URLs within the same domain.
    """
    visited = set()
    discovered_urls = []
    target_domain = urlparse(start_url).netloc

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
    }

    def crawl(url, depth):
        if depth > max_depth:
            return
        if len(discovered_urls) >= max_urls:
            return

        url, _ = urldefrag(url)

        if url in visited:
            return

        visited.add(url)
        discovered_urls.append(url)

        try:
            response = requests.get(
                url, timeout=10, headers=headers, allow_redirects=True
            )
            
            if "text/html" not in response.headers.get("Content-Type", ""):
                return

            soup = BeautifulSoup(response.text, "html.parser")
            links = soup.find_all("a", href=True)

            for link in links:
                href = link.get("href")
                if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
                    continue

                full_url = urljoin(url, href)
                parsed = urlparse(full_url)

                if parsed.netloc != target_domain:
                    continue

                # Normalize URL
                full_url = full_url.split("#")[0]
                
                crawl(full_url, depth + 1)

        except requests.exceptions.RequestException:
            pass
        except Exception:
            pass

    crawl(start_url, 0)
    return discovered_urls


def get_page_content(url):
    """Fetch and return page content with proper headers."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
    }
    try:
        response = requests.get(url, timeout=10, headers=headers)
        return response
    except Exception:
        return None