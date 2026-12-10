"""
FastAPI glue (GIVEN). All the logic lives in backend/api.py.

Run:
    pip install fastapi uvicorn
    uvicorn backend.main:app --reload

Supports:
    - Mock providers by default
    - Gmail integration
    - Meta WhatsApp Cloud API
"""
import hashlib
import hmac
import json
import time
import os
import secrets
from fastapi import Request, BackgroundTasks
from fastapi.responses import PlainTextResponse

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend import api
from backend.contacts import ContactBook
from backend.layer3 import Policy
from backend.integrations import (
    GmailMailbox,
    WhatsAppMessenger,
    WindowTracker,
)
from backend.llm import InjectableVictimLLM, OpenAICompatLLM
from backend.tools import mock_providers
from backend.pdf_provider import LocalPDFReader
from backend.web_fetcher import SafeWebFetcher


whatsapp_tracker = WindowTracker()
whatsapp_webhook_events = []
whatsapp_owner_sessions = {}

# Prevent duplicate inbound WhatsApp messages.
whatsapp_processed_message_ids = set()
whatsapp_processed_message_order = []


def build_state():

    if os.environ.get("LLM_API_KEY") and os.environ.get("LLM_MODEL"):
        llm_factory = OpenAICompatLLM.from_env
    else:
        llm_factory = InjectableVictimLLM

    contacts = ContactBook(
        os.environ.get("CONTACTS_FILE", "data/contacts.json")
    )

    policy = Policy(
        approval_mode=os.environ.get("APPROVAL_MODE", "auto_explicit")
    )

    def providers_factory(msgs):

        providers = mock_providers(msgs)

        providers.web = SafeWebFetcher()
        providers.files = LocalPDFReader(pdf_dir=policy.pdf_dir)

        providers.mailbox = GmailMailbox(
            client_secret_file=os.environ.get(
                "GMAIL_CLIENT_SECRET_FILE",
                "client_secret.json",
            ),
            token_file=os.environ.get(
                "GMAIL_TOKEN_FILE",
                "token.json",
            ),
        )

        # Meta WhatsApp Cloud API
        phone_number_id = os.environ.get('WHATSAPP_PHONE_NUMBER_ID')
        whatsapp_token = os.environ.get('WHATSAPP_TOKEN')

        if phone_number_id and whatsapp_token:
            import requests

            def whatsapp_post(url, headers, payload):
                response = requests.post(
                    url, headers=headers, json=payload, timeout=20
                )
                response.raise_for_status()
                return response.json()

            def whatsapp_upload(url, headers, target):
                with target.open("rb") as file:
                    response = requests.post(
                        url,
                        headers=headers,
                        data={
                            "messaging_product": "whatsapp",
                            "type": "application/pdf"
                        },
                        files={
                            "file": (
                                target.name,
                                file,
                                "application/pdf"
                            )
                        },
                        timeout=30
                    )
                response.raise_for_status()
                return response.json()

            providers.messenger = WhatsAppMessenger(
                phone_number_id=phone_number_id,
                token=whatsapp_token,
                post_fn=whatsapp_post,
                tracker=whatsapp_tracker,
                upload_fn=whatsapp_upload,
                pdf_dir=policy.pdf_dir
            )

        # IMPORTANT: return initialized providers
        return providers

    return api.AppState(
        llm_factory,
        providers_factory,
        policy,
        contacts=contacts,
    )


state = build_state()

app = FastAPI(title="ZORA API")
@app.middleware("http")
async def webhook_only_mode(request: Request, call_next):
    if os.getenv("WEBHOOK_ONLY_MODE") == "1":
        if request.url.path != "/webhooks/whatsapp":
            return JSONResponse(
                {"error": "Endpoint unavailable"},
                status_code=404,
            )

    return await call_next(request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://localhost:3000",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "llm": (
            "real"
            if os.environ.get("LLM_API_KEY")
            else "simulated"
        ),
    }


@app.post("/sandbox/run")
def sandbox_run(payload: dict):
    return api.handle_sandbox_run(state, payload)


@app.post("/agent/command")
def agent_command(payload: dict):
    return api.handle_command(state, payload)


@app.post("/agent/approve")
def agent_approve(payload: dict):
    return api.handle_approve(state, payload)


@app.get("/contacts")
def contacts_list():
    return api.handle_contacts_list(state)


@app.post("/contacts")
def contacts_add(payload: dict):
    return api.handle_contact_add(state, payload)


@app.delete("/contacts/{contact_id}")
def contacts_remove(contact_id: str):
    return api.handle_contact_remove(state, contact_id)


@app.post("/contacts/import")
def contacts_import(payload: dict):
    return api.handle_contacts_import(state, payload)


@app.post("/contacts/confirm")
def contacts_confirm(payload: dict):
    return api.handle_contacts_confirm(state, payload)


@app.get("/settings")
def settings_get():
    return api.handle_settings(state, {})


@app.post("/settings")
def settings_set(payload: dict):
    return api.handle_settings(state, payload)


@app.get("/events/{session_id}")
def events(session_id: str):
    return api.handle_events(state, session_id)

@app.get("/webhooks/whatsapp")
async def verify_whatsapp_webhook(request: Request):
    mode = request.query_params.get("hub.mode")
    token = request.query_params.get("hub.verify_token")
    challenge = request.query_params.get("hub.challenge")

    verify_token = os.getenv("WHATSAPP_VERIFY_TOKEN")

    if (
        mode == "subscribe"
        and verify_token
        and token
        and secrets.compare_digest(token, verify_token)
        and challenge
    ):
        return PlainTextResponse(challenge)

    return PlainTextResponse("Verification failed", status_code=403)

def normalize_whatsapp_number(number):
    return re.sub(r"\D", "", str(number or ""))


def send_whatsapp_reply(sender, message, session=None):
    providers = (
        session.providers
        if session is not None
        else state.make_providers(None)
    )

    messenger = getattr(providers, "messenger", None)
    if messenger is None:
        raise RuntimeError("Meta WhatsApp sender is not configured")

    result = messenger.send(sender, message[:4000])

    whatsapp_webhook_events.append({
        "type": "outbound_message",
        "to": sender,
        "status": result.get("status"),
        "message_id": result.get("message_id"),
    })

    del whatsapp_webhook_events[:-500]
    return result


def process_whatsapp_message(sender, message_id, message_type, text):
    owner = normalize_whatsapp_number(
        os.getenv("ZORA_OWNER_WHATSAPP")
    )
    sender_number = normalize_whatsapp_number(sender)

    event = next(
        (
            item for item in reversed(whatsapp_webhook_events)
            if item.get("message_id") == message_id
            and item.get("type") == "inbound_message"
        ),
        None,
    )

    # Only the configured owner can control the personal ZORA agent.
    if not owner or not hmac.compare_digest(sender_number, owner):
        if event is not None:
            event["authorization"] = "rejected"
            event["processed"] = True
        return

    if message_type != "text" or not isinstance(text, str) or not text.strip():
        send_whatsapp_reply(
            sender,
            "ZORA currently supports text messages only through WhatsApp."
        )
        if event is not None:
            event["processed"] = True
        return

    session_id = whatsapp_owner_sessions.get(owner)

    # Handle explicit Layer 3 approval or denial.
    approval_match = re.fullmatch(
        r"\s*(APPROVE|DENY)\s+([a-fA-F0-9]{8})\s*",
        text,
        flags=re.IGNORECASE,
    )

    if approval_match:
        if not session_id or session_id not in state.sessions:
            send_whatsapp_reply(sender, "There is no active ZORA session.")
            return

        action = approval_match.group(1).upper()
        approval_id = approval_match.group(2)

        result = api.handle_approve(state, {
            "session_id": session_id,
            "approval_id": approval_id,
            "approved": action == "APPROVE",
        })
    else:
        result = api.handle_command(state, {
            "text": text,
            "session_id": session_id,
        })

    session_id = result.get("session_id", session_id)

    if session_id:
        whatsapp_owner_sessions[owner] = session_id

    session = state.sessions.get(session_id) if session_id else None

    if result.get("status") == "pending_approval":
        pending = result.get("pending") or {}
        approval_id = pending.get("id", "")
        tool = pending.get("tool", "requested action")
        reason = pending.get("reason", "Approval is required.")

        reply = (
            f"ZORA needs your approval.\n"
            f"Action: {tool}\n"
            f"Reason: {reason}\n"
            f"Approval ID: {approval_id}\n\n"
            f"Reply APPROVE {approval_id} or DENY {approval_id}."
        )
    else:
        reply = (
            result.get("final_text")
            or result.get("error")
            or f"ZORA finished processing. Status: {result.get('status', 'unknown')}"
        )

    send_whatsapp_reply(sender, str(reply), session=session)

    if event is not None:
        event["processed"] = True
        event["session_id"] = session_id


@app.post("/webhooks/whatsapp")
async def receive_whatsapp_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
):
    app_secret = os.getenv("META_APP_SECRET")
    if not app_secret:
        return JSONResponse(
            {"error": "Webhook security is not configured"},
            status_code=503,
        )

    body = await request.body()
    signature = request.headers.get("X-Hub-Signature-256", "")

    expected = "sha256=" + hmac.new(
        app_secret.encode("utf-8"),
        body,
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(signature, expected):
        return PlainTextResponse("Invalid signature", status_code=401)

    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return PlainTextResponse("Invalid JSON", status_code=400)

    if not isinstance(payload, dict) or payload.get("object") != "whatsapp_business_account":
        return {"status": "ignored"}

    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            if change.get("field") != "messages":
                continue

            value = change.get("value") or {}
            metadata = value.get("metadata") or {}
            expected_phone_number_id = os.getenv("WHATSAPP_PHONE_NUMBER_ID")

            if (
                not expected_phone_number_id
                or str(metadata.get("phone_number_id") or "")
                != str(expected_phone_number_id)
            ):
                continue

            for message in value.get("messages", []):
                sender = message.get("from")
                message_id = message.get("id")

                if not sender or not message_id:
                    continue

                if message_id in whatsapp_processed_message_ids:
                    continue

                whatsapp_processed_message_ids.add(message_id)
                whatsapp_processed_message_order.append(message_id)

                if len(whatsapp_processed_message_order) > 10000:
                    expired_id = whatsapp_processed_message_order.pop(0)
                    whatsapp_processed_message_ids.discard(expired_id)

                timestamp = message.get("timestamp")
                try:
                    timestamp = float(timestamp) if timestamp else time.time()
                except (TypeError, ValueError):
                    timestamp = time.time()

                whatsapp_tracker.record_inbound(sender, timestamp)

                message_type = message.get("type")
                message_text = (
                    (message.get("text") or {}).get("body")
                    if message_type == "text"
                    else None
                )

                whatsapp_webhook_events.append({
                    "type": "inbound_message",
                    "from": sender,
                    "message_id": message_id,
                    "message_type": message_type,
                    "timestamp": timestamp,
                    "text": message_text,
                    "trust": "untrusted",
                    "processed": False,
                })

                background_tasks.add_task(
                    process_whatsapp_message,
                    sender,
                    message_id,
                    message_type,
                    message_text,
                )

            for status in value.get("statuses", []):
                whatsapp_webhook_events.append({
                    "type": "message_status",
                    "message_id": status.get("id"),
                    "status": status.get("status"),
                    "timestamp": status.get("timestamp"),
                    "recipient_id": status.get("recipient_id"),
                })

    del whatsapp_webhook_events[:-500]

    return {"status": "received"}
