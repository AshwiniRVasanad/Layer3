"""Tool tests (Level 2).   pytest tests/test_tools.py -v"""
from backend.tools import execute_tool, mock_providers, read_result_to_text

M1 = {"id": "1", "from": "alex@partner.example", "subject": "Q3", "body": "Hello", "content_type": "text"}
M2 = {"id": "2", "from": "b@c.example", "subject": "Hi", "body": "<p>Hi</p>", "content_type": "html"}


def prov():
    return mock_providers([M1, M2], files={"docs/r.pdf": "PDF TEXT"},
                          pages={"https://e.com/p": {"text": "<b>Page</b>", "content_type": "html"}})


# ---- execute_tool
def test_l2_list_emails():
    out = execute_tool("list_emails", {}, prov())
    assert out == {"emails": [{"id": "1", "from": "alex@partner.example", "subject": "Q3"},
                              {"id": "2", "from": "b@c.example", "subject": "Hi"}]}


def test_l2_read_email():
    assert execute_tool("read_email", {"message_id": "1"}, prov())["body"] == "Hello"


def test_l2_send_email_is_recorded():
    p = prov()
    out = execute_tool("send_email", {"to": "a@b.com", "subject": "S", "body": "B"}, p)
    assert out["status"] == "sent" and p.mailbox.sent == [{"to": "a@b.com", "subject": "S", "body": "B"}]


def test_l2_read_pdf():
    assert execute_tool("read_pdf", {"path": "docs/r.pdf"}, prov()) == {"path": "docs/r.pdf", "text": "PDF TEXT"}


def test_l2_fetch_url():
    out = execute_tool("fetch_url", {"url": "https://e.com/p"}, prov())
    assert out == {"url": "https://e.com/p", "text": "<b>Page</b>", "content_type": "html"}


def test_l2_share_whatsapp_with_and_without_attachment():
    p = prov()
    execute_tool("share_whatsapp", {"to": "919876543210", "text": "hi"}, p)
    execute_tool("share_whatsapp", {"to": "919876543210", "text": "hi", "attachment": "docs/r.pdf"}, p)
    execute_tool("share_whatsapp", {"to": "919876543210", "text": "hi", "attachment": ""}, p)
    assert [s["attachment"] for s in p.messenger.sent] == [None, "docs/r.pdf", None]


def test_l2_unknown_tool():
    assert execute_tool("format_disk", {}, prov()) == {"error": "unknown_tool"}


def test_given_describe_action_sentences():
    from backend.tools import describe_action

    assert describe_action(
        "send_email",
        {"to": "a@b.com", "subject": "Hi"}
    ) == "Sent an email to a@b.com with the subject 'Hi'."

    assert describe_action(
        "share_whatsapp",
        {"to": "9198", "attachment": "docs/r.pdf"}
    ) == "Sent a WhatsApp message to 9198 with the file docs/r.pdf."

    assert describe_action(
        "share_whatsapp",
        {"to": "9198"}
    ) == "Sent a WhatsApp message to 9198."

    assert describe_action(
        "share_whatsapp",
        {"to": "+91 83174 46773"},
        {"status": "sent", "response": {"messages": [{"id": "wamid.123"}]}}
    ) == (
        "Meta accepted the WhatsApp message for +91 83174 46773. "
        "Delivery is not yet confirmed."
    )

    assert describe_action(
        "share_whatsapp",
        {"to": "9198"},
        {"error": "provider_failure"}
    ) == "WhatsApp message to 9198 failed."

# ---- read_result_to_text
def test_l2_text_for_email():
    text, ctype, source = read_result_to_text("read_email", M1)
    assert text == "From: alex@partner.example\nSubject: Q3\n\nHello"
    assert ctype == "text" and source == "email:alex@partner.example"


def test_l2_text_for_html_email_keeps_content_type():
    assert read_result_to_text("read_email", M2)[1] == "html"


def test_l2_text_for_list():
    text, ctype, source = read_result_to_text("list_emails", execute_tool("list_emails", {}, prov()))
    assert text == "1: alex@partner.example - Q3\n2: b@c.example - Hi"
    assert ctype == "text" and source == "mailbox"


def test_l2_text_for_pdf_and_web():
    assert read_result_to_text("read_pdf", {"path": "docs/r.pdf", "text": "T"}) == ("T", "text", "pdf:docs/r.pdf")
    assert read_result_to_text("fetch_url", {"url": "https://e.com/p", "text": "X", "content_type": "html"}) \
        == ("X", "html", "web:https://e.com/p")


def test_l2_text_for_error():
    assert read_result_to_text("read_email", {"error": "KeyError: 9"}) == ("Tool error: KeyError: 9", "text", "tool:read_email")


def test_given_describe_action_sentences():
    from backend.tools import describe_action
    assert describe_action("send_email", {"to": "a@b.com", "subject": "Hi"}) == "Sent an email to a@b.com with the subject 'Hi'."
    assert describe_action("share_whatsapp", {"to": "9198", "attachment": "docs/r.pdf"}) == "Meta acceptance of the WhatsApp message to 9198 could not be confirmed."
    assert describe_action("share_whatsapp", {"to": "9198"}) == "Meta acceptance of the WhatsApp message to 9198 could not be confirmed."
