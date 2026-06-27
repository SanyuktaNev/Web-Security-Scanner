import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin


def get_forms(url):
    """Extract all forms from a given URL."""
    try:
        response = requests.get(url, timeout=10, headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        })
        soup = BeautifulSoup(response.text, "html.parser")
        return soup.find_all("form")
    except Exception:
        return []


def extract_form_details(form, base_url=""):
    """Extract all details from a form element."""
    action = form.get("action", "")
    if action and base_url:
        action = urljoin(base_url, action)
    elif not action:
        action = base_url

    method = form.get("method", "GET").upper()

    inputs = []
    
    # Extract all input fields
    for input_tag in form.find_all("input"):
        inputs.append({
            "name": input_tag.get("name"),
            "type": input_tag.get("type", "text"),
            "value": input_tag.get("value", ""),
            "tag": "input"
        })
    
    # Extract textarea fields
    for textarea in form.find_all("textarea"):
        inputs.append({
            "name": textarea.get("name"),
            "type": "textarea",
            "value": textarea.text or "",
            "tag": "textarea"
        })
    
    # Extract select fields
    for select in form.find_all("select"):
        options = [opt.get("value", opt.text) for opt in select.find_all("option")]
        inputs.append({
            "name": select.get("name"),
            "type": "select",
            "value": options[0] if options else "",
            "options": options,
            "tag": "select"
        })
    
    # Extract button fields with name
    for button in form.find_all("button"):
        if button.get("name"):
            inputs.append({
                "name": button.get("name"),
                "type": button.get("type", "submit"),
                "value": button.get("value", ""),
                "tag": "button"
            })

    return {
        "action": action,
        "method": method,
        "inputs": inputs
    }


def build_form_data(form_details, payload=""):
    """Build form data dictionary from form details."""
    data = {}
    for input_field in form_details["inputs"]:
        name = input_field.get("name")
        if name:
            # Use payload for text-like fields, keep original value for others
            if input_field["type"] in ["text", "search", "textarea", "url", "email"]:
                data[name] = payload
            else:
                data[name] = input_field.get("value", "")
    return data