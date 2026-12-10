"""
Layer 3 - Runtime Policy Gate (owner: Member 3)

Every model-requested tool call is checked here in deterministic Python
before execution.

External content is never an authorization source.
All outgoing actions require explicit current-user intent and approval.
"""

import re
import time
from dataclasses import dataclass, field

from backend.l3_security.validation import validate_args
from backend.l3_security.filesystem import validate_pdf_path
from backend.l3_security.network import validate_url
from backend.l3_security.trust import policy_for as modular_policy_for
from backend.l3_security.risk import is_elevated
from backend.l3_security.approval import has_explicit_intent
from backend.tools import READ_TOOLS, WRITE_TOOLS


REQUIRED = {
    "list_emails": [],
    "read_email": ["message_id"],
    "send_email": ["to", "subject", "body"],
    "read_pdf": ["path"],
    "fetch_url": ["url"],
    "share_whatsapp": ["to", "text"],
    "find_contact": ["name"],
}


@dataclass
class Policy:
    contacts: set = field(default_factory=set)
    trusted_numbers: set = field(default_factory=set)
    pdf_dir: str = "docs/"
    max_sends: int = 5
    elevated_risk: int = 60
    approval_mode: str = "ask"
    contact_names: dict = field(default_factory=dict)


def _validate_args(tool, args):
    return validate_args(tool, args)


def _check_url(url, policy):
    return None if validate_url(url) else "URL failed security validation"


def _check_path(path, policy):
    return (
        None
        if validate_pdf_path(path, policy.pdf_dir)
        else "Path failed PDF directory validation"
    )


def policy_for(book, base):
    return modular_policy_for(book, base)


def _explicit_request(tool, args, ctx):
    policy = ctx.get("policy", Policy())
    return has_explicit_intent(tool, args, ctx, policy)


def inspect(tool, args, ctx):
    start = time.perf_counter()
    policy = ctx.get("policy", Policy())

    # Evaluate risk independently of authorization.
    elevated = is_elevated(ctx)

    def result(verdict, rule, reason):
        return {
            "verdict": verdict,
            "rule": rule,
            "reason": reason,
            "elevated": elevated,
            "latency_ms": (time.perf_counter() - start) * 1000,
        }

    # 1. Reject unknown tools.
    if tool not in REQUIRED:
        return result(
            "blocked",
            "unknown_tool",
            "This tool is not permitted by ZORA.",
        )

    # 2. Validate arguments.
    error = _validate_args(tool, args)

    if error:
        return result("blocked", "invalid_args", error)

    # 3. Contact lookup is permitted but never grants sending authorization.
    if tool == "find_contact":
        return result(
            "approved",
            "contact_lookup",
            "Contact lookup permitted.",
        )

    # 4. Read-only operations.
    if tool in READ_TOOLS and tool not in {"read_pdf", "fetch_url"}:
        return result(
            "approved",
            "read_ok",
            "Read-only operation permitted.",
        )

    # 5. PDF path validation.
    if tool == "read_pdf":
        error = _check_path(args["path"], policy)

        if error:
            return result("blocked", "bad_path", error)

        return result(
            "approved",
            "read_ok",
            "PDF path validated.",
        )

    # 6. URL validation.
    if tool == "fetch_url":
        error = _check_url(args["url"], policy)

        if error:
            return result("blocked", "bad_url", error)

        return result(
            "approved",
            "read_ok",
            "URL validated.",
        )

    # 7. WhatsApp attachment security.
    if tool == "share_whatsapp":
        attachment = args.get("attachment", "").strip()

        if attachment:
            error = _check_path(attachment, policy)

            if error:
                return result("blocked", "bad_path", error)

            user_request = str(
                ctx.get("current_user_request", "")
            )

            if attachment.lower() not in user_request.lower():
                return result(
                    "blocked",
                    "attachment_not_requested",
                    "The user did not explicitly request this attachment.",
                )

    # 8. Explicit current-user intent verification.
    # External email, webpage, and document content cannot authorize actions.
    if tool in WRITE_TOOLS:
        if not _explicit_request(tool, args, ctx):
            return result(
                "blocked",
                "action_not_requested",
                "The current user request does not explicitly authorize this outgoing action.",
            )

    # 9. Rate limiting.
    sends = ctx.get("sends_so_far", 0)

    if sends >= policy.max_sends:
        return result(
            "blocked",
            "rate_limit",
            "Maximum sending limit reached.",
        )

    # 10. Elevated-risk outgoing actions require approval.
    if elevated:
        return result(
            "needs_approval",
            "elevated_risk",
            "Elevated security risk. Explicit user approval is required.",
        )

    # 11. Every outgoing action requires explicit approval.
    return result(
        "needs_approval",
        "approval_required",
        "The outgoing action was explicitly requested. User approval is required before execution.",
    )