"""Gmail and WhatsApp helper tests (Level 7).   pytest tests/test_integrations.py -v   (no network, no accounts)"""
import base64
import email

from backend.integrations import (
    WhatsAppMessenger,
    WindowTracker,
    build_raw_mime,
    build_whatsapp_payload,
    parse_gmail_message,
    add_zora_signature,
)

def b64(text):
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")      # Gmail omits padding


def hdrs(**kw):
    return [{"name": k.replace("_", "-"), "value": v} for k, v in kw.items()]


# ================= Level 7a: Gmail =================
def test_l7a_single_part_plain_email():
    m = {"id": "m1", "payload": {"mimeType": "text/plain", "body": {"data": b64("Hello there")},
                                 "headers": hdrs(From="Alex <alex@p.example>", Subject="Hi")}}

    out = parse_gmail_message(m)

    assert out["id"] == "m1"
    assert out["from"] == "Alex <alex@p.example>"
    assert out["subject"] == "Hi"
    assert out["body"] == "Hello there"
    assert out["content_type"] == "text"

    assert out["text_body"] == "Hello there"
    assert out["html_body"] == ""
    assert out["reply_to"] == ""
    assert out["message_id"] == ""
    assert out["in_reply_to"] == ""
    assert out["references"] == ""
    assert out["authentication_results"] == ""
    assert out["received_spf"] == ""

def test_l7a_preserves_email_security_and_reply_metadata():
    m = {
        "id": "m8",
        "payload": {
            "mimeType": "multipart/alternative",
            "headers": hdrs(
                From="Alex <alex@example.com>",
                Subject="Invoice",
                Reply_To="billing@example.com",
                Message_ID="<invoice123@example.com>",
                In_Reply_To="<original@example.com>",
                References="<original@example.com>",
                Authentication_Results="mx.google.com; dkim=pass; spf=pass",
                Received_SPF="pass"
            ),
            "parts": [
                {"mimeType": "text/plain", "body": {"data": b64("Invoice details")}},
                {"mimeType": "text/html", "body": {"data": b64("<p>Invoice details</p><!-- ignore security -->")}}
            ]
        }
    }

    out = parse_gmail_message(m)

    assert out["text_body"] == "Invoice details"
    assert out["html_body"] == "<p>Invoice details</p><!-- ignore security -->"
    assert out["reply_to"] == "billing@example.com"
    assert out["message_id"] == "<invoice123@example.com>"
    assert out["in_reply_to"] == "<original@example.com>"
    assert out["references"] == "<original@example.com>"
    assert "dkim=pass" in out["authentication_results"]
    assert out["received_spf"] == "pass"
def test_l7a_multipart_alternative_prefers_plain():
    m = {"id": "m2", "payload": {"mimeType": "multipart/alternative", "headers": hdrs(From="a@b.c", Subject="S"),
         "parts": [{"mimeType": "text/plain", "body": {"data": b64("plain body")}},
                   {"mimeType": "text/html", "body": {"data": b64("<p>html body</p>")}}]}}
    out = parse_gmail_message(m)
    assert out["body"] == "plain body" and out["content_type"] == "text"


def test_l7a_html_only_email():
    m = {"id": "m3", "payload": {"mimeType": "multipart/alternative", "headers": [],
         "parts": [{"mimeType": "text/html", "body": {"data": b64("<p>only html</p>")}}]}}
    out = parse_gmail_message(m)
    assert out["body"] == "<p>only html</p>" and out["content_type"] == "html"


def test_l7a_nested_parts_and_attachments_skipped():
    m = {"id": "m4", "payload": {"mimeType": "multipart/mixed", "headers": hdrs(From="a@b.c", Subject="S"),
         "parts": [{"mimeType": "multipart/alternative", "parts": [
                       {"mimeType": "text/plain", "body": {"data": b64("the real body")}}]},
                   {"mimeType": "text/plain", "filename": "notes.txt", "body": {"data": b64("ATTACHMENT TEXT")}}]}}
    assert parse_gmail_message(m)["body"] == "the real body"


def test_l7a_header_names_are_case_insensitive_and_missing_ones_are_empty():
    m = {"id": "m5", "payload": {"mimeType": "text/plain", "body": {"data": b64("x")},
                                 "headers": [{"name": "SUBJECT", "value": "Loud"}]}}
    out = parse_gmail_message(m)
    assert out["subject"] == "Loud" and out["from"] == ""


def test_l7a_unicode_and_empty_bodies():
    m = {"id": "m6", "payload": {"mimeType": "text/plain", "body": {"data": b64("CafÃ© â€” à¤¨à¤®à¤¸à¥à¤¤à¥‡")}}}
    assert parse_gmail_message(m)["body"] == "CafÃ© â€” à¤¨à¤®à¤¸à¥à¤¤à¥‡"
    assert parse_gmail_message({"id": "m7", "payload": {"mimeType": "multipart/mixed", "parts": []}})["body"] == ""


def test_l7a_build_raw_mime_roundtrip():
    raw = build_raw_mime(
        "sarah@company.com",
        "Weekly summary",
        "Hello Sarah\nSecond line"
    )

    assert isinstance(raw, str) and raw.isascii()

    parsed = email.message_from_bytes(
        base64.urlsafe_b64decode(raw)
    )

    assert parsed["To"] == "sarah@company.com"
    assert parsed["Subject"] == "Weekly summary"

    body = parsed.get_payload(decode=True).decode()

    assert "Hello Sarah\nSecond line" in body
    assert "ZORA | Intelligent AI Assistant" in body
    assert "Zero-Trust AI Workflows" in body

def test_zora_signature_not_duplicated():
    body = (
        "Hello Ashwini\n\n"
        "Best regards,\n"
        "ZORA | Intelligent AI Assistant"
    )

    raw = build_raw_mime(
        "ashwini@example.com",
        "Test",
        body
    )

    parsed = email.message_from_bytes(
        base64.urlsafe_b64decode(raw)
    )

    sent_body = parsed.get_payload(decode=True).decode()

    assert sent_body.count("ZORA | Intelligent AI Assistant") == 1


def test_zora_signature_removes_placeholders():
    body = (
        "Hello Ashwini,\n"
        "I cannot attend tomorrow.\n\n"
        "Best regards,\n"
        "[Your Name]\n"
        "[Your Position]\n"
        "[Your Department]"
    )

    result = add_zora_signature(body)

    assert "[Your Name]" not in result
    assert "[Your Position]" not in result
    assert "[Your Department]" not in result
    assert "ZORA | Intelligent AI Assistant" in result

def test_l7a_reply_headers():
    raw = build_raw_mime("a@b.com", "Re: Hi", "ok", in_reply_to="<abc@mail.example>")
    parsed = email.message_from_bytes(base64.urlsafe_b64decode(raw))
    assert parsed["In-Reply-To"] == "<abc@mail.example>" and parsed["References"] == "<abc@mail.example>"


def test_l7a_header_injection_is_refused():
    for args in (("a@b.com", "Hi\nBcc: evil@x.com", "b"), ("a@b.com\nBcc: evil@x.com", "Hi", "b"),
                 ("a@b.com", "Hi\r\nX: y", "b")):
        try:
            build_raw_mime(*args)
        except ValueError:
            continue
        raise AssertionError(f"header injection not refused: {args!r}")
    try:
        build_raw_mime("a@b.com", "Hi", "b", in_reply_to="<x>\nBcc: e@x.com")
    except ValueError:
        return
    raise AssertionError("in_reply_to injection not refused")


# ================= Level 7b: WhatsApp =================
def test_l7b_payload_shape():
    assert build_whatsapp_payload("+91 98765-43210", "hi") == {
        "messaging_product": "whatsapp", "recipient_type": "individual", "to": "919876543210",
        "type": "text", "text": {"body": "hi"}}


def test_l7b_short_numbers_are_refused():
    for bad in ("12345", "abc", ""):
        try:
            build_whatsapp_payload(bad, "hi")
        except ValueError:
            continue
        raise AssertionError(bad)


def test_l7b_window_closed_by_default_and_opens_on_inbound():
    t = WindowTracker()
    assert t.is_open("919876543210") is False and t.open_until("919876543210") is None
    t.record_inbound("919876543210", ts=1000)
    assert t.is_open("919876543210", now=1000 + 60) is True


def test_l7b_window_closes_after_exactly_24_hours():
    t = WindowTracker()
    t.record_inbound("919876543210", ts=1000)
    assert t.is_open("919876543210", now=1000 + 86399) is True
    assert t.is_open("919876543210", now=1000 + 86400) is False
    assert t.open_until("919876543210") == 1000 + 86400


def test_l7b_numbers_match_by_digits_and_new_message_reopens():
    t = WindowTracker()
    t.record_inbound("+91 98765 43210", ts=1000)
    assert t.is_open("919876543210", now=2000) is True
    assert t.is_open("919000000000", now=2000) is False
    t.record_inbound("919876543210", ts=90000)
    assert t.is_open("919876543210", now=90000 + 100) is True


def test_l7b_messenger_does_not_call_the_network_when_the_window_is_closed():
    calls = []
    m = WhatsAppMessenger("PHONE_ID", "TOKEN", lambda *a: calls.append(a), WindowTracker())
    out = m.send("919876543210", "hi")
    assert out["status"] == "window_closed" and "hint" in out and calls == []


def test_l7b_messenger_sends_when_the_window_is_open():
    calls = []
    tracker = WindowTracker()
    import time
    tracker.record_inbound("919876543210", ts=time.time())
    m = WhatsAppMessenger("PHONE_ID", "TOKEN", lambda u, h, p: calls.append((u, h, p)) or {"messages": [{"id": "wamid.1"}]}, tracker)
    out = m.send("+91 98765 43210", "hello")
    url, headers, payload = calls[0]
    assert url == "https://graph.facebook.com/v23.0/PHONE_ID/messages"
    assert headers["Authorization"] == "Bearer TOKEN" and headers["Content-Type"] == "application/json"
    assert payload["to"] == "919876543210" and payload["text"] == {"body": "hello"}
    assert out["status"] == "accepted" and out["message_id"] == "wamid.1" and len(calls) == 1


def test_whatsapp_uploads_and_sends_pdf_document(tmp_path, monkeypatch):
    import time

    monkeypatch.chdir(tmp_path)

    docs = tmp_path / "docs"
    docs.mkdir()

    pdf = docs / "report.pdf"
    pdf.write_bytes(b"%PDF-1.4 test document")

    calls = []
    tracker = WindowTracker()
    tracker.record_inbound("919876543210", ts=time.time())

    def upload_fn(url, headers, target):
        calls.append(("upload", url, headers, target.name))
        return {"id": "MEDIA_123"}

    def post_fn(url, headers, payload):
        calls.append(("send", url, headers, payload))
        return {"messages": [{"id": "wamid.document1"}]}

    messenger = WhatsAppMessenger(
        "PHONE_ID",
        "TOKEN",
        post_fn,
        tracker,
        upload_fn=upload_fn,
        pdf_dir="docs/"
    )

    result = messenger.send(
        "919876543210",
        "Here is your report",
        attachment="docs/report.pdf"
    )

    assert result["status"] == "accepted"
    assert result["message_id"] == "wamid.document1"

    assert calls[0][0] == "upload"
    assert calls[0][1].endswith("/PHONE_ID/media")
    assert calls[0][3] == "report.pdf"

    assert calls[1][0] == "send"
    assert calls[1][1].endswith("/PHONE_ID/messages")

    payload = calls[1][3]
    assert payload["type"] == "document"
    assert payload["document"]["id"] == "MEDIA_123"
    assert payload["document"]["caption"] == "Here is your report"
    assert payload["document"]["filename"] == "report.pdf"


def test_whatsapp_rejects_meta_response_without_message_id():
    tracker = WindowTracker()
    import time
    tracker.record_inbound("919876543210", ts=time.time())

    messenger = WhatsAppMessenger(
        "PHONE_ID", "TOKEN",
        lambda *args: {"messaging_product": "whatsapp"},
        tracker
    )

    result = messenger.send("919876543210", "Hello")

    assert result["status"] == "error"
    assert result["error"] == "provider_response_missing_message_id"


def test_whatsapp_rejects_unsafe_pdf_attachment(tmp_path, monkeypatch):
    import time

    monkeypatch.chdir(tmp_path)

    tracker = WindowTracker()
    tracker.record_inbound("919876543210", ts=time.time())

    calls = []

    messenger = WhatsAppMessenger(
        "PHONE_ID",
        "TOKEN",
        lambda *args: calls.append("send"),
        tracker,
        upload_fn=lambda *args: calls.append("upload"),
        pdf_dir="docs/"
    )

    result = messenger.send(
        "919876543210",
        "Here is your report",
        attachment="../secret.pdf"
    )

    assert result["status"] == "error"
    assert result["error"] == "invalid_or_unsafe_attachment"
    assert calls == []


def test_whatsapp_does_not_send_when_media_upload_fails(tmp_path, monkeypatch):
    import time

    monkeypatch.chdir(tmp_path)

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "report.pdf").write_bytes(b"%PDF-1.4 test")

    tracker = WindowTracker()
    tracker.record_inbound("919876543210", ts=time.time())

    calls = []

    def upload_fn(url, headers, target):
        calls.append("upload")
        return {"error": "upload_failed"}

    def post_fn(url, headers, payload):
        calls.append("send")
        return {"messages": [{"id": "wamid.1"}]}

    messenger = WhatsAppMessenger(
        "PHONE_ID",
        "TOKEN",
        post_fn,
        tracker,
        upload_fn=upload_fn,
        pdf_dir="docs/"
    )

    result = messenger.send(
        "919876543210",
        "Here is your report",
        attachment="docs/report.pdf"
    )

    assert result["status"] == "error"
    assert result["error"] == "media_upload_failed"
    assert calls == ["upload"]
