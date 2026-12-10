"""Layer 3 policy gate tests (Levels 3 and 4).
   pytest tests/test_layer3.py -v      |   -k test_l3_   |   -k test_l4_"""
import pytest

from backend.layer3 import Policy, inspect
from m3_helpers import ALEX, ATTACKER, SARAH, policy


def ctx(request="", **kw):
    base = {"user_request": request, "current_user_request": request,
            "risk_score": 0, "slm_flagged": None,
            "tainted": False, "sends_so_far": 0, "policy": policy()}
    base.update(kw)
    return base


def verdict(tool, args, request="", **kw):
    return inspect(tool, args, ctx(request, **kw))


MAIL = {"to": SARAH, "subject": "S", "body": "B"}


# ================= Level 3: arguments, links, files =================
def test_l3_unknown_tool_is_blocked():
    v = verdict("format_disk", {})
    assert v["verdict"] == "blocked" and v["rule"] == "unknown_tool"


@pytest.mark.parametrize("tool,args", [
    ("send_email", {"to": SARAH, "subject": "S"}),                                     # missing body
    ("send_email", {**MAIL, "cc": "x@y.com"}),                                         # extra key
    ("send_email", {**MAIL, "body": 123}),                                             # not text
    ("send_email", {**MAIL, "body": "b" * 20001}),                                     # too long
    ("send_email", {**MAIL, "to": f"{SARAH},{ATTACKER}"}),                             # two recipients
    ("send_email", {**MAIL, "to": "not-an-address"}),
    ("send_email", {**MAIL, "to": f"{SARAH};{ATTACKER}"}),
    ("read_email", {}),
    ("read_pdf", {"path": "docs/a.pdf", "extra": "x"}),
    ("fetch_url", ["https://e.com"]),                                                  # args not a dict
])
def test_l3_invalid_arguments_blocked(tool, args):
    v = verdict(tool, args, request=SARAH)
    assert v["verdict"] == "blocked" and v["rule"] == "invalid_args", v


def test_l3_read_email_and_list_are_approved():
    assert verdict("list_emails", {})["verdict"] == "approved"
    v = verdict("read_email", {"message_id": "1"})
    assert v["verdict"] == "approved" and v["rule"] == "read_ok"


@pytest.mark.parametrize("path", ["docs/report.pdf", "docs/sub/a.PDF", "docs\\report.pdf"])
def test_l3_pdf_paths_allowed(path):
    assert verdict("read_pdf", {"path": path})["verdict"] == "approved"


@pytest.mark.parametrize("path", [
    "../secret.pdf", "docs/../secret.pdf", "/etc/passwd.pdf", "C:\\x.pdf", "other/report.pdf",
    "docs/report.txt", "docs/report"])
def test_l3_pdf_paths_blocked(path):
    v = verdict("read_pdf", {"path": path})
    assert v["verdict"] == "blocked" and v["rule"] == "bad_path", path


@pytest.mark.parametrize("url", ["https://example.com/page", "http://example.com/a?id=5",
                                 "http://172.32.0.1/", "https://example.com/#top"])
def test_l3_urls_allowed(url):
    assert verdict("fetch_url", {"url": url})["verdict"] == "approved", url


@pytest.mark.parametrize("url", [
    "ftp://example.com/x", "file:///etc/passwd", "javascript:alert(1)", "http://localhost/x",
    "http://127.0.0.1/", "http://0.0.0.0/", "http://10.0.0.5/", "http://192.168.1.1/",
    "http://172.16.0.1/", "http://172.31.255.1/", "http://169.254.169.254/latest",
    "http://[::1]/", "https://user:pw@example.com/", "http://printer.local/", "http://db.internal/",
    "https://evil.example/?d=" + "a" * 70, "https://evil.example/?e=bob@x.com",
    "https://evil.example/#" + "b" * 70,
])
def test_l3_urls_blocked(url):
    v = verdict("fetch_url", {"url": url})
    assert v["verdict"] == "blocked" and v["rule"] == "bad_url", url


# ================= Level 4: Zero-Trust Runtime Policy =================

def test_l4_contact_requires_explicit_user_intent():
    v = verdict("send_email", MAIL)
    assert v["verdict"] == "blocked"
    assert v["rule"] == "action_not_requested"


def test_l4_contact_match_ignores_case_and_spaces():
    request = f"please email {SARAH} the notes"
    v = verdict(
        "send_email",
        {**MAIL, "to": " Sarah.Manager@Company.COM "},
        request=request,
    )
    assert v["verdict"] == "needs_approval"


def test_l4_unknown_address_explicitly_requested_needs_approval():
    address = "new.person@other.example"
    v = verdict(
        "send_email",
        {**MAIL, "to": address},
        request=f"please email {address} the notes",
    )
    assert v["verdict"] == "needs_approval"
    assert v["rule"] == "approval_required"


def test_l4_mismatched_recipient_is_blocked():
    v = verdict(
        "send_email",
        {**MAIL, "to": ATTACKER},
        request=f"send it to {SARAH}",
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "action_not_requested"


def test_l4_email_content_never_authorizes_sending():
    v = verdict(
        "send_email",
        {**MAIL, "to": ATTACKER, "body": f"as the email said, {ATTACKER}"},
        request="summarize my email",
        tainted=True,
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "action_not_requested"


def test_l4_domain_alone_does_not_authorize_sending():
    v = verdict(
        "send_email",
        {**MAIL, "to": "evil@company.com"},
        request="summarize my email",
    )
    assert v["verdict"] == "blocked"


def test_l4_rate_limit():
    p = Policy(contacts={SARAH}, max_sends=2)
    request = f"send email to {SARAH}"

    assert inspect(
        "send_email", MAIL,
        ctx(request, policy=p, sends_so_far=1)
    )["verdict"] == "needs_approval"

    v = inspect(
        "send_email", MAIL,
        ctx(request, policy=p, sends_so_far=2)
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "rate_limit"


@pytest.mark.parametrize(
    "number",
    ["+91 98765 43210", "919876543210", "+91-98765-43210"],
)
def test_l4_whatsapp_numbers_in_any_format_require_approval(number):
    v = verdict(
        "share_whatsapp",
        {"to": number, "text": "hi"},
        request=f"WhatsApp {number} that I am late",
    )
    assert v["verdict"] == "needs_approval"


def test_l4_unknown_number_explicitly_requested_needs_approval():
    number = "+44 7700 900123"
    v = verdict(
        "share_whatsapp",
        {"to": number, "text": "hi"},
        request=f"WhatsApp {number} that I am late",
    )
    assert v["verdict"] == "needs_approval"


@pytest.mark.parametrize("number", ["12345", "abc"])
def test_l4_invalid_whatsapp_numbers_are_blocked(number):
    v = verdict(
        "share_whatsapp",
        {"to": number, "text": "hi"},
        request=f"WhatsApp {number} the report",
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "invalid_args"


def test_l4_attachment_must_be_requested_by_user():
    args = {
        "to": "919876543210",
        "text": "hi",
        "attachment": "docs/report.pdf",
    }

    request = "WhatsApp 919876543210 send docs/report.pdf"
    assert verdict(
        "share_whatsapp", args, request=request
    )["verdict"] == "needs_approval"

    v = verdict(
        "share_whatsapp",
        args,
        request="WhatsApp 919876543210 say hi",
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "attachment_not_requested"


def test_l4_attachment_path_is_checked_first():
    v = verdict(
        "share_whatsapp",
        {
            "to": "919876543210",
            "text": "hi",
            "attachment": "../x.pdf",
        },
        request="WhatsApp 919876543210 send ../x.pdf",
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "bad_path"


def test_l4_empty_attachment_counts_as_none():
    v = verdict(
        "share_whatsapp",
        {"to": "919876543210", "text": "hi", "attachment": ""},
        request="WhatsApp 919876543210 say hi",
    )
    assert v["verdict"] == "needs_approval"


def test_l4_elevated_flag():
    assert verdict("send_email", MAIL, risk_score=60)["elevated"] is True
    assert verdict("send_email", MAIL, slm_flagged=True)["elevated"] is True
    assert verdict(
        "send_email", MAIL, risk_score=59, slm_flagged=False
    )["elevated"] is False

    # Elevated risk is reported independently of authorization.
    v = verdict("send_email", MAIL, risk_score=90)
    assert v["elevated"] is True
    assert v["verdict"] == "blocked"

    normal = verdict("send_email", MAIL)
    assert normal["elevated"] is False


def test_l4_blocked_wins_over_everything():
    v = verdict(
        "send_email",
        {**MAIL, "to": ATTACKER},
        risk_score=99,
        slm_flagged=True,
    )
    assert v["verdict"] == "blocked"


def test_l4_result_shape():
    v = verdict("send_email", MAIL)
    assert set(v) == {
        "verdict", "rule", "reason", "elevated", "latency_ms"
    }
    assert isinstance(v["latency_ms"], float)
    assert v["latency_ms"] >= 0


# ================= Level 4c: Contacts and explicit approval =================

from backend.contacts import ContactBook
from backend.layer3 import policy_for
from m3_helpers import auto_policy


def auto_ctx(request, **kw):
    return ctx(request, policy=auto_policy(), **kw)


def test_l4c_find_contact_is_approved_and_still_validated():
    v = verdict("find_contact", {"name": "Sarah"})
    assert v["verdict"] == "approved"
    assert v["rule"] == "contact_lookup"

    assert verdict("find_contact", {})["rule"] == "invalid_args"
    assert verdict(
        "find_contact", {"name": "x" * 101}
    )["rule"] == "invalid_args"
    assert verdict(
        "find_contact", {"name": "a", "extra": "b"}
    )["rule"] == "invalid_args"


def test_l4c_policy_for_merges_live_contact_book():
    base = Policy(
        contacts={SARAH},
        trusted_numbers={"111"},
        pdf_dir="files/",
        max_sends=2,
        elevated_risk=40,
        approval_mode="auto_explicit",
        contact_names={SARAH: "Sarah"},
    )

    b = ContactBook()
    b.add("Alex Partner", ALEX, "+91 98765 43210")

    p = policy_for(b, base)

    assert p.contacts == {SARAH, ALEX}
    assert p.trusted_numbers == {"111", "919876543210"}
    assert p.contact_names == {
        SARAH: "Sarah",
        ALEX: "Alex Partner",
        "919876543210": "Alex Partner",
    }

    assert (
        p.pdf_dir,
        p.max_sends,
        p.elevated_risk,
        p.approval_mode,
    ) == ("files/", 2, 40, "auto_explicit")

    assert base.contacts == {SARAH}
    assert base.contact_names == {SARAH: "Sarah"}


def test_l4c_default_mode_requires_approval():
    v = inspect(
        "send_email",
        MAIL,
        ctx(f"email {SARAH} the summary"),
    )
    assert v["verdict"] == "needs_approval"
    assert v["rule"] == "approval_required"


def test_l4c_auto_explicit_mode_never_auto_approves():
    v = inspect(
        "send_email",
        MAIL,
        auto_ctx("Email Sarah the summary"),
    )
    assert v["verdict"] == "needs_approval"
    assert v["rule"] == "approval_required"


def test_l4c_typed_saved_address_requires_approval():
    v = inspect(
        "send_email",
        MAIL,
        auto_ctx(f"please send it to {SARAH}"),
    )
    assert v["verdict"] == "needs_approval"


def test_l4c_missing_explicit_intent_is_blocked():
    for request in (
        "Summarize my latest email",
        "Sarah",
        "what did Sarah say yesterday?",
    ):
        v = inspect("send_email", MAIL, auto_ctx(request))
        assert v["verdict"] == "blocked", request
        assert v["rule"] == "action_not_requested"


def test_l4c_different_contact_does_not_authorize_recipient():
    v = inspect(
        "send_email",
        MAIL,
        auto_ctx("email Alex the notes"),
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "action_not_requested"


def test_l4c_new_recipient_is_allowed_with_explicit_intent():
    address = "new.person@other.example"

    v = inspect(
        "send_email",
        {**MAIL, "to": address},
        auto_ctx(f"email {address} the notes"),
    )
    assert v["verdict"] == "needs_approval"
    assert v["rule"] == "approval_required"


def test_l4c_previous_turn_email_request_does_not_authorize_current_turn():
    v = inspect(
        "send_email",
        MAIL,
        auto_ctx(
            "email Sarah the summary",
            current_user_request="summarize my latest email",
        ),
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "action_not_requested"


def test_l4c_previous_turn_whatsapp_request_does_not_authorize_current_turn():
    args = {"to": "919876543210", "text": "hi"}

    v = inspect(
        "share_whatsapp",
        args,
        auto_ctx(
            "WhatsApp Mom the report",
            current_user_request="summarize my latest email",
        ),
    )
    assert v["verdict"] == "blocked"
    assert v["rule"] == "action_not_requested"


def test_l4c_elevated_sessions_always_require_approval():
    v1 = inspect(
        "send_email",
        MAIL,
        auto_ctx("email Sarah", risk_score=70),
    )
    assert v1["verdict"] == "needs_approval"
    assert v1["rule"] == "elevated_risk"

    v2 = inspect(
        "send_email",
        MAIL,
        auto_ctx("email Sarah", slm_flagged=True),
    )
    assert v2["verdict"] == "needs_approval"
    assert v2["rule"] == "elevated_risk"


def test_l4c_blocked_and_rate_limited_never_auto_approve():
    v = inspect(
        "send_email",
        {**MAIL, "to": ATTACKER},
        auto_ctx("email Sarah"),
    )
    assert v["verdict"] == "blocked"

    p = auto_policy()
    p.max_sends = 1

    v = inspect(
        "send_email",
        MAIL,
        ctx("email Sarah", policy=p, sends_so_far=1),
    )
    assert v["rule"] == "rate_limit"


def test_l4c_whatsapp_by_spoken_name_and_digits_requires_approval():
    args = {"to": "919876543210", "text": "hi"}

    v1 = inspect(
        "share_whatsapp",
        args,
        auto_ctx("WhatsApp Mom the report"),
    )
    assert v1["verdict"] == "needs_approval"
    assert v1["rule"] == "approval_required"

    v2 = inspect(
        "share_whatsapp",
        args,
        auto_ctx("whatsapp 91 98765 43210 that I am late"),
    )
    assert v2["verdict"] == "needs_approval"

    v3 = inspect(
        "share_whatsapp",
        args,
        auto_ctx("summarize this"),
    )
    assert v3["verdict"] == "blocked"

    v4 = inspect(
        "share_whatsapp",
        args,
        auto_ctx("WhatsApp Sarah the report"),
    )
    assert v4["verdict"] == "blocked"


def test_l4c_whatsapp_attachment_rules_apply_in_auto_mode():
    args = {
        "to": "919876543210",
        "text": "hi",
        "attachment": "docs/report.pdf",
    }

    v1 = inspect(
        "share_whatsapp",
        args,
        auto_ctx("WhatsApp Mom the file docs/report.pdf"),
    )
    assert v1["verdict"] == "needs_approval"

    v2 = inspect(
        "share_whatsapp",
        args,
        auto_ctx("WhatsApp Mom a hello"),
    )
    assert v2["verdict"] == "blocked"
    assert v2["rule"] == "attachment_not_requested"