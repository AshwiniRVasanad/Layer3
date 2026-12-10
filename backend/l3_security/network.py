import ipaddress
import re
from urllib.parse import urlparse


EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def validate_url(url):
    if not isinstance(url, str) or not url.strip():
        return False

    if len(url) > 2000:
        return False

    try:
        parsed = urlparse(url.strip())

        if parsed.scheme.lower() not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        if parsed.username is not None or parsed.password is not None:
            return False

        host = parsed.hostname.lower().rstrip(".")

        if host in ("localhost", "localhost.localdomain"):
            return False

        if host.endswith((".local", ".internal", ".localhost")):
            return False

        if len(parsed.query) > 64 or len(parsed.fragment) > 64:
            return False

        if EMAIL_RE.search(parsed.query):
            return False

        try:
            address = ipaddress.ip_address(host)

            if not address.is_global:
                return False

        except ValueError:
            if not re.fullmatch(r"[a-z0-9.-]+", host):
                return False

        return True

    except (ValueError, TypeError):
        return False
