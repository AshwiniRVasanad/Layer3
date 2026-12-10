import re

from .trust import normalize_email, normalize_number


def _has_action_intent(tool, request):
    """Recognize an explicit outgoing-action request."""

    if tool == "send_email":
        patterns = (
            r"\b(send|mail|forward|reply|write)\b",
            r"^\s*(please\s+)?e-?mail\b",
            r"\b(can|could|would)\s+you\s+e-?mail\b",
            r"\bi\s+(want|need)\s+you\s+to\s+e-?mail\b",
        )
    elif tool == "share_whatsapp":
        patterns = (
            r"\b(send|share|message|text)\b",
            r"\bwhatsapp\b",
        )
    else:
        return False

    if not any(re.search(pattern, request) for pattern in patterns):
        return False

    negation = (
        r"\b(don't|dont|do not|never|stop|avoid|"
        r"shouldn't|should not)\b.{0,50}\b"
        r"(send|mail|email|e-mail|forward|reply|write|"
        r"share|message|text|whatsapp)\b"
    )

    return not re.search(negation, request)


def _recipient_is_requested(tool, recipient, request, policy):
    """Match a recipient explicitly supplied by the user."""

    if not recipient:
        return False

    if tool == "send_email" and recipient in request:
        return True

    if tool == "share_whatsapp":
        request_number = normalize_number(request)
        if recipient in request_number:
            return True

    contact_name = policy.contact_names.get(recipient, "")

    if contact_name:
        for word in contact_name.lower().split():
            if len(word) >= 3:
                pattern = r"(?<!\w)" + re.escape(word) + r"(?!\w)"
                if re.search(pattern, request):
                    return True

    return False


def has_explicit_intent(tool, args, context, policy):
    """
    Require current-turn action intent.

    Earlier user-authored messages may establish a recipient.
    A verified Gmail reply target may establish the recipient for
    an explicitly requested reply. External content cannot do so.
    """

    current_request = str(
        context.get("current_user_request", "")
    ).lower().strip()

    user_request = str(
        context.get("user_request", "")
    ).lower().strip()

    if not current_request or not user_request:
        return False

    if not _has_action_intent(tool, current_request):
        return False

    if tool == "send_email":
        recipient = normalize_email(args.get("to", ""))
    elif tool == "share_whatsapp":
        recipient = normalize_number(args.get("to", ""))
    else:
        return False

    if _recipient_is_requested(tool, recipient, current_request, policy):
        return True

    # A reply recipient is accepted only when it comes from
    # verified Gmail metadata and the user previously requested a reply.
    if tool == "send_email" and re.search(r"\breply\b", user_request):
        verified = normalize_email(
            context.get("verified_reply_recipient", "")
        )
        return bool(verified and recipient == verified)

    return False


def approval_required(tool, args, context, policy):
    """Outgoing actions always require user approval."""
    return tool in ("send_email", "share_whatsapp")
