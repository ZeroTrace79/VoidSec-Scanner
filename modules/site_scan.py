"""Low-impact, same-host website review for authorized targets.

This module makes ordinary GET requests only. It does not submit forms,
guess credentials, exploit findings, or follow redirects to another host.
"""

from __future__ import annotations

import socket
import time
from collections import deque
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urldefrag, urljoin, urlparse, urlunparse
from urllib.request import HTTPRedirectHandler, Request, build_opener


USER_AGENT = "VoidSec-Site-Scanner/1.0 (authorized low-impact review)"
TIMEOUT = 8
MAX_RESPONSE_BYTES = 1_000_000
DEFAULT_MAX_PAGES = 60
REQUEST_DELAY = 0.15

FINDING_NAMES = {
    "missing_security_header": "Missing security header",
    "cookie_without_secure": "Cookie missing Secure attribute",
    "cookie_without_httponly": "Cookie missing HttpOnly attribute",
    "insecure_form_action": "Insecure form destination",
    "password_in_get_form": "Password field in GET form",
    "mixed_content": "Mixed HTTP/HTTPS content",
    "technology_disclosure": "Server technology disclosure",
    "public_file_server_error": "Public file returned server error",
}


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = set()
        self.forms = []
        self._form = None
        self.mixed_resources = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self.links.add(attrs["href"])
        elif tag == "form":
            self._form = {
                "method": (attrs.get("method") or "get").lower(),
                "action": attrs.get("action") or "",
                "has_password": False,
            }
        elif tag == "input" and self._form is not None:
            if (attrs.get("type") or "").lower() == "password":
                self._form["has_password"] = True

        if tag in ("script", "iframe", "img", "link"):
            attr = "href" if tag == "link" else "src"
            resource = attrs.get(attr, "")
            if resource.startswith("http://"):
                self.mixed_resources.append(resource)

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class _SameHostRedirect(HTTPRedirectHandler):
    def __init__(self, hostname):
        super().__init__()
        self.hostname = hostname.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if (urlparse(newurl).hostname or "").lower() != self.hostname:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _normalize_target(value):
    value = value.strip()
    if not value:
        raise ValueError("Please enter a website address.")
    if "://" not in value:
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid http:// or https:// website address.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in the website address are not supported.")
    # Keep an optional port, but start at the origin root.
    netloc = parsed.netloc
    return urlunparse((parsed.scheme, netloc, "/", "", "", ""))


def _same_host(url, hostname):
    return (urlparse(url).hostname or "").lower() == hostname.lower()


def _resolve_ips(hostname):
    try:
        rows = socket.getaddrinfo(hostname, None)
        return sorted({row[4][0] for row in rows})
    except OSError:
        return []


def _fetch(url, hostname):
    if not _same_host(url, hostname):
        return None
    request = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"})
    opener = build_opener(_SameHostRedirect(hostname))
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            content_type = response.headers.get("Content-Type", "")
            raw = response.read(MAX_RESPONSE_BYTES)
            encoding = response.headers.get_content_charset() or "utf-8"
            text = raw.decode(encoding, errors="replace") if "text/html" in content_type.lower() or not content_type else ""
            return {
                "url": response.geturl(),
                "status": response.status,
                "headers": response.headers,
                "text": text,
            }
    except HTTPError as exc:
        return {
            "url": exc.geturl(),
            "status": exc.code,
            "headers": exc.headers,
            "text": "",
        }
    except (URLError, TimeoutError, OSError):
        return None


def _finding(severity, kind, message, evidence=None, page=None):
    item = {
        "severity": severity,
        "type": kind,
        "name": FINDING_NAMES.get(kind, kind),
        "message": message,
    }
    if evidence:
        item["evidence"] = evidence
    if page:
        item["page"] = page
    return item


def _inspect(page):
    findings = []
    headers = page["headers"]
    url = page["url"]
    secure = urlparse(url).scheme == "https"

    recommended = (
        ("Content-Security-Policy", "info", "Content Security Policy header is missing."),
        ("X-Content-Type-Options", "info", "X-Content-Type-Options header is missing."),
        ("Referrer-Policy", "info", "Referrer-Policy header is missing."),
        ("Permissions-Policy", "info", "Permissions-Policy header is missing."),
    )
    for header, severity, message in recommended:
        if not headers.get(header):
            findings.append(_finding(severity, "missing_security_header", message, header, url))
    if secure and not headers.get("Strict-Transport-Security"):
        findings.append(_finding("info", "missing_security_header", "HTTPS response has no HSTS header.", "Strict-Transport-Security", url))

    cookies = headers.get_all("Set-Cookie", []) or []
    for cookie in cookies:
        first = cookie.split(";", 1)[0][:120]
        lowered = cookie.lower()
        if secure and "secure" not in lowered:
            findings.append(_finding("low", "cookie_without_secure", "Cookie is missing the Secure attribute.", first, url))
        if "httponly" not in lowered:
            findings.append(_finding("info", "cookie_without_httponly", "Cookie is missing the HttpOnly attribute.", first, url))

    parser = _PageParser()
    parser.feed(page["text"])
    for form in parser.forms:
        action = urljoin(url, form["action"] or url)
        if secure and urlparse(action).scheme == "http":
            findings.append(_finding("medium", "insecure_form_action", "HTTPS page contains a form posting to HTTP.", action, url))
        if form["has_password"] and form["method"] == "get":
            findings.append(_finding("medium", "password_in_get_form", "Password field appears in a GET form; submitted values may enter URLs and logs.", action, url))
    for resource in parser.mixed_resources:
        if secure:
            findings.append(_finding("low", "mixed_content", "HTTPS page references an HTTP resource.", resource[:200], url))

    server = headers.get("Server")
    powered_by = headers.get("X-Powered-By")
    if server or powered_by:
        findings.append(_finding(
            "info", "technology_disclosure", "Response headers disclose server technology; this is informational.",
            {"server": server, "x_powered_by": powered_by}, url,
        ))

    links = set()
    for href in parser.links:
        target = urldefrag(urljoin(url, href)).url
        parts = urlparse(target)
        if (parts.scheme in ("http", "https") and _same_host(target, urlparse(url).hostname)
                and not parts.path.lower().endswith((".pdf", ".jpg", ".jpeg", ".png", ".gif", ".zip", ".css", ".js"))):
            links.add(target)
    return findings, links


def scan_site(url, max_pages=DEFAULT_MAX_PAGES, progress=None):
    """Review up to ``max_pages`` same-host HTML pages using GET requests only."""
    target = _normalize_target(url)
    hostname = urlparse(target).hostname
    try:
        max_pages = max(1, min(int(max_pages), 200))
    except (TypeError, ValueError):
        max_pages = DEFAULT_MAX_PAGES

    result = {
        "target": target,
        "hostname": hostname,
        "ips": _resolve_ips(hostname),
        "pages_scanned": 0,
        "findings": [],
        "errors": [],
    }
    queue = deque([target])
    visited = set()
    while queue and len(visited) < max_pages:
        current = queue.popleft()
        if current in visited or not _same_host(current, hostname):
            continue
        visited.add(current)
        page = _fetch(current, hostname)
        if page is None:
            result["errors"].append(f"Could not retrieve {current}")
        else:
            result["pages_scanned"] += 1
            findings, links = _inspect(page)
            result["findings"].extend(findings)
            for link in sorted(links):
                if link not in visited and len(visited) + len(queue) < max_pages:
                    queue.append(link)
        if progress:
            progress(len(visited), max_pages, current)
        time.sleep(REQUEST_DELAY)

    for name in ("robots.txt", "sitemap.xml"):
        resource = urljoin(target, name)
        page = _fetch(resource, hostname)
        if page and page["status"] >= 500:
            result["findings"].append(_finding("info", "public_file_server_error", f"Server returned an error for {name}.", page=resource))

    # Remove repeated notices when the same header/cookie is seen on several pages.
    unique = {}
    for item in result["findings"]:
        key = (item["type"], repr(item.get("evidence")), item.get("page"))
        unique[key] = item
    result["findings"] = list(unique.values())
    return result

