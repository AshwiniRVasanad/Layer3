"""
Gmail and WhatsApp helpers (owner: Member 3).

The parts that need the internet (OAuth login, the real HTTP call) are wired
by hand in Level 7 - see the guide. Everything here is plain Python, so the tests
need no accounts and no network.
"""
import base64
import time
from email.message import EmailMessage


# ----- Level 7a: Gmail ------------------------------------------------------
def _b64decode(data):
    """GIVEN. Gmail sends body data as base64url without padding."""
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", errors="replace")

def parse_gmail_message(msg):
    payload = msg.get("payload", {})

    headers = {
        h["name"].lower(): h["value"]
        for h in payload.get("headers", [])
    }

    plain, html = [], []

    def walk(part):
        if part.get("filename"):
            return

        mime = part.get("mimeType", "").lower()
        data = (part.get("body") or {}).get("data")

        if data and mime == "text/plain":
            plain.append(_b64decode(data))
        elif data and mime == "text/html":
            html.append(_b64decode(data))

        for sub in part.get("parts") or []:
            walk(sub)

    walk(payload)

    text_body = "\n".join(plain)
    html_body = "\n".join(html)

    if text_body:
        body, ctype = text_body, "text"
    elif html_body:
        body, ctype = html_body, "html"
    else:
        body, ctype = "", "text"

    return {
        "id": msg.get("id", ""),
        "thread_id": msg.get("threadId", ""),
        "from": headers.get("from", ""),
        "subject": headers.get("subject", ""),
        "body": body,
        "content_type": ctype,

        # Preserve both MIME representations.
        "text_body": text_body,
        "html_body": html_body,

        # Reply and threading metadata.
        "reply_to": headers.get("reply-to", ""),
        "message_id": headers.get("message-id", ""),
        "in_reply_to": headers.get("in-reply-to", ""),
        "references": headers.get("references", ""),

        # Authentication evidence; not proof of content safety.
        "authentication_results": headers.get(
            "authentication-results", ""
        ),
        "received_spf": headers.get("received-spf", ""),
    }

def build_raw_mime(to, subject, body, in_reply_to=None, references=None):
    ZORA_SIGNATURE = """Best regards,
ZORA | Intelligent AI Assistant
Your AI-powered personal productivity companion

Smart assistance. Secure execution. Human-approved actions.
Powered by ZORA — Zero-Trust AI Workflows."""

ZORA_SIGNATURE = """Best regards,
ZORA | Intelligent AI Assistant
Your AI-powered personal productivity companion

Smart assistance. Secure execution. Human-approved actions.
Powered by ZORA — Zero-Trust AI Workflows."""

def add_zora_signature(body):
    body = str(body or "").strip()

    # Prevent duplicate ZORA signatures.
    if "ZORA | Intelligent AI Assistant" in body:
        return body

    # Remove unfinished signature placeholders.
    lines = [
        line for line in body.splitlines()
        if not (
            line.strip().startswith("[")
            and line.strip().endswith("]")
        )
    ]

    # Remove an existing generic sign-off.
    while lines and lines[-1].strip().lower() in {
        "best regards,", "best regards",
        "regards,", "regards",
        "sincerely,", "sincerely"
    }:
        lines.pop()

    body = "\n".join(lines).rstrip()

    return f"{body}\n\n{ZORA_SIGNATURE}" if body else ZORA_SIGNATURE


def build_raw_mime(to, subject, body, in_reply_to=None, references=None):
    """Build a Gmail-compatible RFC 822 message with optional reply headers."""
    for value in (to, subject, in_reply_to or "", references or ""):
        if "\n" in value or "\r" in value:
            raise ValueError("header values must be one line")

    m = EmailMessage()
    m["To"], m["Subject"] = to, subject

    if in_reply_to:
        m["In-Reply-To"] = in_reply_to
        reference_chain = (references or "").strip()
        if in_reply_to not in reference_chain.split():
            reference_chain = f"{reference_chain} {in_reply_to}".strip()
        m["References"] = reference_chain or in_reply_to
    elif references:
        m["References"] = references

    m.set_content(add_zora_signature(body))
    return base64.urlsafe_b64encode(m.as_bytes()).decode("ascii")


# ----- Level 7b: WhatsApp (Meta Cloud API) -----------------------------------
def build_whatsapp_payload(to, text):
    """LEVEL 7b. The JSON body for POST /<PHONE_NUMBER_ID>/messages:
      {"messaging_product": "whatsapp", "recipient_type": "individual", "to": <digits only>,
       "type": "text", "text": {"body": text}}
    "to" = the number with every non-digit removed; fewer than 8 digits -> ValueError."""
    import re
    digits = re.sub(r"\D", "", to)
    if len(digits) < 8:
        raise ValueError("invalid phone number")
    return {"messaging_product": "whatsapp", "recipient_type": "individual", "to": digits,
            "type": "text", "text": {"body": text}}


class WindowTracker:
    """LEVEL 7b. WhatsApp only lets you send free-form messages for 24 hours after
    the person last messaged YOUR number. Track that per phone number (digits only).
      record_inbound(number, ts=None)   remember a message that arrived (ts = seconds, default now)
      is_open(number, now=None)         True if the last inbound message is less than 24 h old
      open_until(number)                seconds timestamp when the window closes, or None"""
    WINDOW = 24 * 3600

    def __init__(self):
        self._last = {}

    def record_inbound(self, number, ts=None):
        import re
        self._last[re.sub(r"\D", "", number)] = time.time() if ts is None else ts

    def is_open(self, number, now=None):
        import re
        last = self._last.get(re.sub(r"\D", "", number))
        now = time.time() if now is None else now
        return last is not None and (now - last) < self.WINDOW

    def open_until(self, number):
        import re
        last = self._last.get(re.sub(r"\D", "", number))
        return None if last is None else last + self.WINDOW


class WhatsAppMessenger:
    """Meta WhatsApp Cloud API sender with PDF document support."""

    MAX_ATTACHMENT_SIZE = 20 * 1024 * 1024

    def __init__(
        self, phone_number_id, token, post_fn, tracker,
        api_version="v23.0", upload_fn=None, pdf_dir="docs/"
    ):
        self.phone_number_id = phone_number_id
        self.token = token
        self.post_fn = post_fn
        self.tracker = tracker
        self.api_version = api_version
        self.upload_fn = upload_fn
        self.pdf_dir = pdf_dir

    def _resolve_attachment(self, attachment):
        from pathlib import Path

        if not isinstance(attachment, str) or not attachment.strip():
            raise ValueError("invalid_attachment_path")

        root = Path(self.pdf_dir).resolve()
        target = (Path.cwd() / attachment).resolve(strict=True)

        target.relative_to(root)

        if not target.is_file() or target.suffix.lower() != ".pdf":
            raise ValueError("invalid_attachment_file")

        if target.stat().st_size > self.MAX_ATTACHMENT_SIZE:
            raise ValueError("attachment_too_large")

        if target.stat().st_size == 0:
            raise ValueError("empty_attachment")

        return target

    def _upload_attachment(self, target):
        if not self.upload_fn:
            return None, {
                "status": "error",
                "error": "media_upload_not_configured"
            }

        url = (
            f"https://graph.facebook.com/{self.api_version}/"
            f"{self.phone_number_id}/media"
        )

        headers = {"Authorization": f"Bearer {self.token}"}

        response = self.upload_fn(url, headers, target)

        media_id = response.get("id") if isinstance(response, dict) else None

        if not media_id:
            return None, {
                "status": "error",
                "error": "media_upload_failed",
                "response": response
            }

        return media_id, None

    def send(self, to, text, attachment=None):
        if not isinstance(text, str) or not text.strip():
            return {"status": "error", "error": "empty_message"}

        if not self.tracker.is_open(to):
            return {
                "status": "window_closed",
                "hint": "ask the person to message the number first, or use a template"
            }

        payload = build_whatsapp_payload(to, text)

        if attachment:
            try:
                target = self._resolve_attachment(attachment)
            except (ValueError, OSError, TypeError):
                return {
                    "status": "error",
                    "error": "invalid_or_unsafe_attachment"
                }

            media_id, error = self._upload_attachment(target)

            if error:
                return error

            payload = {
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": build_whatsapp_payload(to, text)["to"],
                "type": "document",
                "document": {
                    "id": media_id,
                    "caption": text,
                    "filename": target.name
                }
            }

        url = (
            f"https://graph.facebook.com/{self.api_version}/"
            f"{self.phone_number_id}/messages"
        )

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}"
        }

        response = self.post_fn(url, headers, payload)

        messages = response.get("messages", []) if isinstance(response, dict) else []
        message_id = messages[0].get("id") if messages else None

        if not message_id:
            return {
                "status": "error",
                "error": "provider_response_missing_message_id",
                "response": response
            }

        return {
            "status": "accepted",
            "message_id": message_id,
            "response": response
        }


# ----- Level 7a: Real Gmail provider ----------------------------------------
class GmailMailbox:
    """Real Gmail API provider with persistent OAuth authentication."""

    SCOPES = [
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/gmail.send",
    ]

    def __init__(self, client_secret_file="client_secret.json",
                 token_file="token.json", service=None):
        self.client_secret_file = client_secret_file
        self.token_file = token_file
        self.service = service

    def authenticate(self):
        from pathlib import Path
        from google.auth.transport.requests import Request
        from google.oauth2.credentials import Credentials
        from google_auth_oauthlib.flow import InstalledAppFlow
        from googleapiclient.discovery import build

        creds = None
        token_path = Path(self.token_file)

        if token_path.exists():
            try:
                creds = Credentials.from_authorized_user_file(
                    str(token_path), self.SCOPES
                )
            except (ValueError, OSError):
                creds = None

        if creds and not creds.has_scopes(self.SCOPES):
            creds = None

        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())

        if not creds or not creds.valid:
            flow = InstalledAppFlow.from_client_secrets_file(
                self.client_secret_file, self.SCOPES
            )
            creds = flow.run_local_server(
                port=0,
                access_type="offline",
                prompt="consent"
            )

        token_path.write_text(creds.to_json(), encoding="utf-8")

        self.service = build(
            "gmail", "v1", credentials=creds,
            cache_discovery=False
        )
        return self

    def _api(self):
        if self.service is None:
            self.authenticate()
        return self.service

    def list(self):
        response = self._api().users().messages().list(
            userId="me",
            labelIds=["INBOX"],
            maxResults=10
        ).execute()

        emails = []

        for item in response.get("messages", []):
            msg = self._api().users().messages().get(
                userId="me",
                id=item["id"],
                format="metadata",
                metadataHeaders=["From", "Subject"]
            ).execute()

            headers = {
                h["name"].lower(): h["value"]
                for h in msg.get("payload", {}).get("headers", [])
            }

            emails.append({
                "id": msg["id"],
                "from": headers.get("from", ""),
                "subject": headers.get("subject", "")
            })

        return emails

    def get(self, message_id):
        msg = self._api().users().messages().get(
            userId="me",
            id=message_id,
            format="full"
        ).execute()

        return parse_gmail_message(msg)

    def send(self, to, subject, body, thread_id=None, in_reply_to=None, references=None):
        raw = build_raw_mime(
            to, subject, body,
            in_reply_to=in_reply_to,
            references=references
        )

        message = {"raw": raw}
        if thread_id:
            message["threadId"] = thread_id

        response = self._api().users().messages().send(
            userId="me",
            body=message
        ).execute()

        return {
            "status": "sent",
            "id": response.get("id"),
            "thread_id": response.get("threadId"),
            "to": to
        }
