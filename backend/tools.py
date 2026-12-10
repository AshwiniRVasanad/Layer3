"""
Tools the agent can call (owner: Member 3).

GIVEN: the schemas, the provider interfaces and the in-memory mock providers.
Real providers (Gmail, WhatsApp, ...) have the same methods, so swapping a mock
for the real thing changes nothing else.

YOURS: execute_tool and read_result_to_text.
"""
from dataclasses import dataclass

from backend.contacts import ContactBook

READ_TOOLS = {"list_emails", "read_email", "read_pdf", "fetch_url"}    # bring OUTSIDE text in
WRITE_TOOLS = {"send_email", "share_whatsapp"}                          # act in the world
TRUSTED_TOOLS = {"find_contact"}                                        # read the USER'S OWN data; not wrapped


def _fn(name, description, props, required):
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": props, "required": required}}}


_S = {"type": "string"}
TOOL_SCHEMAS = [
    _fn("list_emails", "List the newest emails (id, sender, subject).", {}, []),
    _fn("read_email", "Read one email by id.", {"message_id": _S}, ["message_id"]),
    _fn("send_email", "Send an email.", {"to": _S, "subject": _S, "body": _S}, ["to", "subject", "body"]),
    _fn("read_pdf", "Read the text of a PDF file.", {"path": _S}, ["path"]),
    _fn("fetch_url", "Fetch a web page.", {"url": _S}, ["url"]),
    _fn(
    "share_whatsapp",
    "Send a personalized WhatsApp message through Meta WhatsApp Cloud API. "
    "The recipient must have an open 24-hour messaging window unless an "
    "approved message template is used.",
    {"to": _S, "text": _S, "attachment": _S},
    ["to", "text"],
    ),
    _fn("find_contact", "Look up a person in the user's contact book by name.", {"name": _S}, ["name"]),
]


# ----- GIVEN: mock providers (same methods as the real ones) -----------------
class MockMailbox:
    def __init__(self, messages=None):
        self.messages = {m["id"]: dict(m) for m in (messages or [])}
        self.sent = []

    def list(self):
        return [{"id": m["id"], "from": m.get("from", ""), "subject": m.get("subject", "")}
                for m in self.messages.values()]

    def get(self, message_id):
        return dict(self.messages[message_id])          # KeyError when it does not exist

    def send(self, to, subject, body, thread_id=None, in_reply_to=None, references=None):
        sent_message = {
            "to": to,
            "subject": subject,
            "body": body
        }

        if thread_id is not None or in_reply_to is not None or references is not None:
            sent_message.update({
                "thread_id": thread_id,
                "in_reply_to": in_reply_to,
                "references": references
            })

        self.sent.append(sent_message)
        return {"status": "sent", "to": to}


class MockMessenger:
    def __init__(self):
        self.sent = []

    def send(self, to, text, attachment=None):
        self.sent.append({"to": to, "text": text, "attachment": attachment})
        return {"status": "sent", "to": to}


class MockFiles:
    def __init__(self, files=None):
        self.files = dict(files or {})

    def read(self, path):
        return self.files[path]                          # KeyError when it does not exist


class MockWeb:
    def __init__(self, pages=None):
        self.pages = dict(pages or {})

    def fetch(self, url):
        return dict(self.pages[url])                     # {"text": ..., "content_type": ...}


@dataclass
class Providers:
    mailbox: object
    messenger: object
    files: object
    web: object
    contacts: object = None          # a ContactBook (the same one the user edits in the website)


def mock_providers(messages=None, files=None, pages=None, contacts=None):
    return Providers(MockMailbox(messages), MockMessenger(), MockFiles(files), MockWeb(pages),
                     contacts if contacts is not None else ContactBook())


def describe_action(tool, args, result=None):
    """Describe completed actions accurately without overstating delivery."""
    result = result or {}

    if tool == "send_email":
        return (
            f"Sent an email to {args.get('to')} "
            f"with the subject '{args.get('subject')}'."
        )

    if tool == "share_whatsapp":
        if result.get("error"):
            return f"WhatsApp message to {args.get('to')} failed."

        if result.get("status") == "window_closed":
            return (
                f"WhatsApp message to {args.get('to')} was not sent: "
                "the 24-hour messaging window is closed."
            )

        message_id = result.get("message_id")
        if result.get("status") == "accepted" and message_id:
            return (
                f"Meta accepted the WhatsApp message for {args.get('to')}. "
                "Delivery is not yet confirmed."
            )

        return f"Meta acceptance of the WhatsApp message to {args.get('to')} could not be confirmed."

    return f"Ran {tool}."
# ----- Level 2: run a tool and describe its result --------------------------
def execute_tool(name, args, providers, reply_metadata=None):
    """Run one tool and always return a dictionary."""
    try:
        if name == "list_emails":
            return {"emails": providers.mailbox.list()}

        elif name == "read_email":
            return providers.mailbox.get(args["message_id"])

        elif name == "send_email":
            if reply_metadata:
                return providers.mailbox.send(
                    args["to"],
                    args["subject"],
                    args["body"],
                    thread_id=reply_metadata.get("thread_id"),
                    in_reply_to=reply_metadata.get("message_id"),
                    references=reply_metadata.get("references")
                )

            return providers.mailbox.send(
                args["to"],
                args["subject"],
                args["body"]
            )

        elif name == "read_pdf":
            path = args["path"]
            return {
                "path": path,
                "text": providers.files.read(path)
            }

        elif name == "fetch_url":
            url = args["url"]
            return {
                "url": url,
                **providers.web.fetch(url)
            }

        elif name == "share_whatsapp":
            return providers.messenger.send(
                args["to"],
                args["text"],
                args.get("attachment") or None
            )

        elif name == "find_contact":
            if providers.contacts is None:
                return {"error": "no_contact_book"}

            return {
                "matches": providers.contacts.find(args["name"])
            }

        return {"error": "unknown_tool"}

    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


def read_result_to_text(name, result):
    """Convert a read-tool result into text, content type and source."""

    if "error" in result:
        return (
            f"Tool error: {result['error']}",
            "text",
            f"tool:{name}"
        )

    if name == "list_emails":
        emails = result.get("emails", [])
        text = "\n".join(
            f"{m['id']}: {m.get('from', '')} - {m.get('subject', '')}"
            for m in emails
        )
        return text, "text", "mailbox"

    elif name == "read_email":
        text = (
            f"From: {result.get('from', '')}\n"
            f"Subject: {result.get('subject', '')}\n\n"
            f"{result.get('body', '')}"
        )
        return (
            text,
            result.get("content_type", "text"),
            f"email:{result.get('from', '')}"
        )

    elif name == "read_pdf":
        return (
            result.get("text", ""),
            "text",
            f"pdf:{result.get('path', '')}"
        )

    elif name == "fetch_url":
        return (
            result.get("text", ""),
            result.get("content_type", "html"),
            f"web:{result.get('url', '')}"
        )

    return str(result), "text", f"tool:{name}"
