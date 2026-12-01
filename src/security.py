"""Fail-closed validation for untrusted network data and local download paths."""
import hashlib
import ipaddress
import os
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
HOSTS = ("k2s.cc", "keep2share.cc")

def valid_service_url(value):
    if not isinstance(value, str) or any(ord(c) < 33 or ord(c) == 127 for c in value) or "\\" in value:
        return False
    try:
        u = urlsplit(value)
        host = u.hostname or ""
        return (u.scheme == "https" and u.username is None and u.password is None
                and u.port in (None, 443) and not u.fragment
                and any(host == d or host.endswith("." + d) for d in HOSTS))
    except ValueError:
        return False

def secure_captcha_url(value):
    """Accept only the known official CAPTCHA endpoint; never fetch over HTTP."""
    if not isinstance(value, str) or any(ord(c) < 33 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("Invalid CAPTCHA URL")
    try:
        u = urlsplit(value)
        if (u.scheme not in ("http", "https") or u.hostname != "k2s.cc"
                or u.username is not None or u.password is not None or u.port is not None
                or u.path != "/api/v2/captcha.html" or u.fragment):
            raise ValueError("Unexpected CAPTCHA endpoint")
        result = urlunsplit(("https", "k2s.cc", u.path, u.query, ""))
        if not valid_service_url(result):
            raise ValueError("Invalid CAPTCHA URL")
        return result
    except ValueError:
        raise ValueError("Unexpected CAPTCHA endpoint") from None

def safe_api_diagnostic(status_code, data):
    """Classify failures without exposing keys, URLs, IDs or server text."""
    if status_code != 200:
        return f"HTTP {status_code}"
    if not isinstance(data, dict):
        return "Invalid JSON response structure"
    url = data.get("url")
    if url is not None and not valid_service_url(url):
        if isinstance(url, str) and url.startswith("http://"):
            return "Download URL rejected: insecure HTTP"
        return "Download URL rejected: outside HTTPS allowlist or malformed"
    if data.get("status") == "error":
        raw = data.get("message")
        message = raw.lower() if isinstance(raw, str) else ""
        if "key" in message:
            return "API rejected download key"
        if any(x in message for x in ("rate", "limit", "wait", "cooldown")):
            return "API rate limit or waiting requirement"
        if any(x in message for x in ("ban", "block", "denied", "not available")):
            return "API denied or unavailable"
        if "captcha" in message or "challenge" in message:
            return "API rejected CAPTCHA or challenge"
        return "API error (details redacted)"
    return "HTTP 200 without a usable download URL"

def valid_proxy_url(value):
    try:
        u = urlsplit(value)
        ip = ipaddress.ip_address(u.hostname or "")
        return (u.scheme in ("http", "https", "socks4", "socks5", "socks5h")
                and ip.version == 4 and ip.is_global and not ip.is_multicast
                and u.port is not None and 1 <= u.port <= 65535
                and u.username is None and u.password is None
                and not u.path and not u.query and not u.fragment)
    except (TypeError, ValueError):
        return False

def safe_file_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise ValueError("Invalid file ID")
    return value

def safe_filename(value):
    if (not isinstance(value, str) or not value or len(value) > 240
            or value in (".", "..") or value.endswith((" ", "."))
            or any(ord(c) < 32 or ord(c) == 127 or c in '<>:"/\\|?*' for c in value)):
        raise ValueError("Unsafe file name")
    stem = value.split(".")[0].rstrip(" ").upper()
    if re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³]", stem):
        raise ValueError("Reserved file name")
    return value

def download_dir(file_id):
    root = DATA_DIR / "downloads"
    target = root / safe_file_id(file_id)
    for p in (DATA_DIR, root, target):
        if p.is_symlink():
            raise ValueError("Symlink in download path")
    target.mkdir(parents=True, exist_ok=True)
    return target

def checked_path(root, name):
    path = Path(root) / safe_filename(name)
    if path.is_symlink():
        raise ValueError("Symlink in download path")
    return str(path)

def valid_range_response(response, start, end, total):
    """end is exclusive; require exact range, total, and unencoded body."""
    if response.status_code != 206 or not 0 <= start < end <= total:
        return False
    if response.headers.get("Content-Range", "").strip() != f"bytes {start}-{end-1}/{total}":
        return False
    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
        return False
    length = response.headers.get("Content-Length")
    return length is None or length.strip() == str(end - start)

def expected_sha256():
    value = os.environ.get("K2S_EXPECTED_SHA256", "").strip().lower()
    if value and not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("K2S_EXPECTED_SHA256 must be a 64-character hex digest")
    return value

def hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()
