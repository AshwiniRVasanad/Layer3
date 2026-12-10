import ipaddress
import socket
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse


MAX_BYTES = 2 * 1024 * 1024
MAX_TEXT = 20000
TIMEOUT = 12


def validate_public_url(url):
    parsed = urlparse(url)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")

    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid URL or credentials in URL.")

    host = parsed.hostname.lower().rstrip(".")

    if host == "localhost" or host.endswith((".local", ".internal")):
        raise ValueError("Local hostnames are not allowed.")

    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(
                    host, parsed.port or (443 if parsed.scheme == "https" else 80),
                    type=socket.SOCK_STREAM
                )
            ]
        except socket.gaierror:
            raise ValueError("Unable to resolve website hostname.")

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Private or non-public network destinations are blocked.")

    return parsed


class TextExtractor(HTMLParser):
    IGNORED = {"script", "style", "noscript", "svg", "head", "template"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag.lower() in self.IGNORED:
            self.skip_depth += 1
        elif tag.lower() in {"p", "div", "br", "li", "h1", "h2", "h3", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag.lower() in self.IGNORED and self.skip_depth:
            self.skip_depth -= 1
        elif tag.lower() in {"p", "div", "li", "h1", "h2", "h3", "tr"}:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip_depth:
            text = data.strip()
            if text:
                self.parts.append(text)

    def get_text(self):
        return " ".join(" ".join(self.parts).split())[:MAX_TEXT]


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl)
        validate_public_url(target)
        return super().redirect_request(req, fp, code, msg, headers, target)


class SafeWebFetcher:
    def fetch(self, url):
        validate_public_url(url)

        opener = urllib.request.build_opener(SafeRedirectHandler())
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "ZORA-SafeWebFetcher/1.0"}
        )

        with opener.open(request, timeout=TIMEOUT) as response:
            final_url = response.geturl()
            validate_public_url(final_url)

            content_type = response.headers.get_content_type().lower()
            if content_type not in {"text/html", "text/plain"}:
                raise ValueError("Unsupported webpage content type.")

            data = response.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("Webpage exceeds the 2 MB size limit.")

            charset = response.headers.get_content_charset() or "utf-8"
            decoded = data.decode(charset, errors="replace")

            if content_type == "text/html":
                parser = TextExtractor()
                parser.feed(decoded)
                text = parser.get_text()
                kind = "html"
            else:
                text = " ".join(decoded.split())[:MAX_TEXT]
                kind = "text"

            if not text:
                raise ValueError("No readable text found on webpage.")

            return {
                "text": text,
                "content_type": kind,
                "final_url": final_url
            }
