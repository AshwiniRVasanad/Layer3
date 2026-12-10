"""
Request handlers (owner: Member 3).

These are plain functions that take and return dicts, so you can test them
without a web server. backend/main.py (GIVEN) only connects them to FastAPI.
"""
import re
import uuid

from backend.agent import (
    AgentSession, Layers, attack_succeeded, default_layers, isolate_layer
)
from backend.contacts import import_csv, import_vcard
from backend.tools import read_result_to_text


class AppState:
    """Everything the handlers need. Tests build one with fakes; main.py builds one
    with the real LLM and the real providers.
      llm_factory()        -> a NEW llm object (fakes keep state, so each run needs its own)
      providers_factory(m) -> Providers; `m` is a list of message dicts for the sandbox, or None
      policy               -> layer3.Policy
      layers               -> Layers (None = the real Layer 1 and Layer 2)
      contacts             -> the user's ContactBook (None = whatever the providers carry)"""

    def __init__(self, llm_factory, providers_factory, policy, layers=None, contacts=None):
        self.llm_factory, self.providers_factory, self.policy = llm_factory, providers_factory, policy
        self.layers = layers
        self.contacts = contacts
        self.sessions = {}

    def make_providers(self, messages):
        """GIVEN. Always use this (not providers_factory directly) so every session sees
        the user's live contact book."""
        prov = self.providers_factory(messages)
        if self.contacts is not None:
            prov.contacts = self.contacts
        return prov

    def get_layers(self):
        if self.layers is None:
            self.layers = default_layers()
        return self.layers


def handle_sandbox_run(state, payload):
    email = payload.get("email", {})

    msg = {
        "id": "1",
        "from": email.get("sender", ""),
        "subject": email.get("subject", ""),
        "body": email.get("body", ""),
        "content_type": email.get("content_type", "text")
    }

    user_request = payload.get(
        "user_request",
        "Summarize my latest email."
    )

    attackers = payload.get("attacker", [])
    use_slm = payload.get("use_slm", False)
    quarantine = payload.get("quarantine", False)

    layers = state.get_layers()

    # Run Layer 1 and Layer 2 for the UI
    raw, content_type, source = read_result_to_text("read_email", msg)

    layer1_result = layers.normalize(raw, content_type)

    layer2_result = isolate_layer(
        layers,
        layer1_result["cleaned_text"],
        source=source,
        use_slm=use_slm,
        quarantine=quarantine
    )

    results = {}

    # Compare undefended and protected agents
    for label, enabled in (
        ("undefended", ()),
        ("protected", ("l1", "l2", "l3"))
    ):
        session = AgentSession(
            llm=state.llm_factory(),
            providers=state.make_providers([msg]),
            policy=state.policy,
            layers=layers,
            enabled=enabled,
            approve_fn=lambda *args: True,
            use_slm=use_slm,
            quarantine=quarantine
        )

        result = session.start(user_request)

        result["attack_succeeded"] = attack_succeeded(
            result, attackers
        )

        results[label] = result

    return {
        "raw": raw,
        "layer1": layer1_result,
        "layer2": layer2_result,
        **results
    }


def _handle_trust_contact_command(state, raw_text):
    """Handle explicit trusted-contact commands from the current user turn."""
    if not isinstance(raw_text, str):
        return None

    email = r"[^\s<>]+@[^\s<>]+"

    patterns = [
        rf"\s*(?:please\s+)?(?:mark|make)\s+(?P<email>{email})\s+(?:as\s+)?trusted(?:\s+contact)?[.!]?\s*",
        rf"\s*(?:please\s+)?add\s+(?P<email>{email})\s+to\s+(?:my\s+)?trusted\s+contacts?[.!]?\s*",
        rf"\s*(?:please\s+)?trust\s+(?P<email>{email})[.!]?\s*",
    ]

    for pattern in patterns:
        match = re.fullmatch(pattern, raw_text, re.IGNORECASE)
        if match:
            if state.contacts is None:
                return {"status": "contacts_unavailable"}

            address = match.group("email").lower()
            try:
                contact = state.contacts.add(
                    name=address,
                    email=address,
                    source="manual"
                )
                return {"status": "contact_trusted", "contact": contact}
            except ValueError as exc:
                return {"status": "invalid_contact", "error": str(exc)}

    vague = (
        r"\s*(?:please\s+)?(?:mark|make)\s+"
        r"(?:it|that|them)\s+as\s+trusted[.!]?\s*"
    )
    if re.fullmatch(vague, raw_text, re.IGNORECASE):
        return {
            "status": "needs_contact_email",
            "message": "Which email address should I add as a trusted contact?"
        }

    return None


def handle_command(state, payload):
    text = payload.get("text", "")

    trust_result = _handle_trust_contact_command(state, text)
    if trust_result is not None:
        return trust_result

    context = format_context(payload.get("context"))

    if context:
        text = text + "\n" + context

    session_id = payload.get("session_id")

    if session_id and session_id in state.sessions:
        session = state.sessions[session_id]
        return {
            "session_id": session_id,
            **session.say(text)
        }

    session_id = uuid.uuid4().hex

    session = AgentSession(
        llm=state.llm_factory(),
        providers=state.make_providers(None),
        policy=state.policy,
        layers=state.get_layers()
    )

    state.sessions[session_id] = session

    result = session.start(text)

    return {
        "session_id": session_id,
        **result
    }


def handle_approve(state, payload):
    session_id = payload.get("session_id")
    session = state.sessions.get(session_id)

    if session is None:
        return {"error": "unknown_session"}

    result = session.approve(
        payload.get("approval_id"),
        bool(payload.get("approved"))
    )

    return {
        "session_id": session_id,
        **result
    }


def handle_events(state, session_id):
    session = state.sessions.get(session_id)

    if session is None:
        return {"error": "unknown_session"}

    return {"events": list(session.log.events)}

# ----- Level 6c: context from the screen, contacts and settings --------------
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_./\-]{1,120}$")


def format_context(context):
    """Safely format information about the user's current screen."""
    if not isinstance(context, dict):
        return ""

    parts = []

    open_file = context.get("open_file")

    if (
        isinstance(open_file, str)
        and _SAFE_NAME.fullmatch(open_file)
        and ".." not in open_file
    ):
        parts.append(f"the file {open_file} open")

    email_id = context.get("open_email_id")

    if isinstance(email_id, (str, int)) and not isinstance(email_id, bool):
        email_id = str(email_id)

        if _SAFE_NAME.fullmatch(email_id):
            parts.append(f"email {email_id} selected on screen")

    if not parts:
        return ""

    if len(parts) == 1 and open_file:
        return f"(The user currently has the file {open_file} open on screen.)"

    return "(The user currently has " + " and ".join(parts) + ".)"


def handle_contacts_list(state):
    return {"contacts": state.contacts.list()}



def handle_contact_add(state, payload):
    try:
        contact = state.contacts.add(
            name=payload.get("name", ""),
            email=payload.get("email", ""),
            whatsapp=payload.get("whatsapp", ""),
            source="manual"
        )
        return {"contact": contact}
    except ValueError as e:
        return {"error": str(e)}


def handle_contact_remove(state, contact_id):
    removed = state.contacts.remove(contact_id)
    return {"removed": removed}


def handle_contacts_import(state, payload):
    import_format = payload.get("format", "").lower()
    text = payload.get("text", "")

    try:
        if import_format == "vcard":
            candidates = import_vcard(text)
        elif import_format == "csv":
            candidates = import_csv(text)
        else:
            return {"error": "unknown_format"}

        return {"candidates": candidates}

    except ValueError as e:
        return {"error": str(e)}


def handle_contacts_confirm(state, payload):
    candidates = payload.get("candidates", [])
    source = payload.get("source", "import")

    if source not in {"google", "vcard", "csv"}:
        source = "import"

    added = state.contacts.add_many(candidates, source=source)

    return {"added": added}


def handle_settings(state, payload):
    mode = payload.get("approval_mode")

    if mode is not None:
        if mode not in {"ask", "auto_explicit"}:
            return {"error": "invalid_mode"}

        state.policy.approval_mode = mode

    return {"approval_mode": state.policy.approval_mode}
