import re

REQUIRED = {
    "list_emails": [],
    "read_email": ["message_id"],
    "send_email": ["to", "subject", "body"],
    "read_pdf": ["path"],
    "fetch_url": ["url"],
    "share_whatsapp": ["to", "text"],
    "find_contact": ["name"],
}

OPTIONAL = {
    "share_whatsapp": {"attachment"},
}

LIMITS = {
    "to": 254,
    "subject": 200,
    "body": 20000,
    "text": 4000,
    "url": 2000,
    "path": 300,
    "message_id": 200,
    "attachment": 300,
    "name": 100,
}

EMAIL_RE = re.compile(
    r"^[^@\s<>,;\"']+@[^@\s<>,;\"']+\.[^@\s<>,;\"']+$"
)


def validate_tool(tool):
    """Check whether the requested tool is registered."""
    return tool in REQUIRED


def validate_args(tool, args):
    """
    Validate tool arguments.

    Returns:
        None: arguments are valid.
        str: validation failure reason.
    """

    if not validate_tool(tool):
        return "unknown tool"

    if not isinstance(args, dict):
        return "arguments must be an object"

    required = set(REQUIRED[tool])
    optional = OPTIONAL.get(tool, set())

    if not required.issubset(args):
        return "missing required argument"

    if not set(args).issubset(required | optional):
        return "unexpected argument"

    for key, value in args.items():

        if not isinstance(value, str):
            return "argument must be text"

        if len(value) > LIMITS.get(key, 5000):
            return "argument too long"

        if key in required and not value.strip():
            return "empty required argument"

    if tool == "send_email":
        address = args["to"].strip()

        if not EMAIL_RE.fullmatch(address):
            return "invalid email address"

    if tool == "share_whatsapp":
        recipient = args["to"].strip()

        if not re.fullmatch(r"\+?[0-9\s().-]+", recipient):
            return "invalid WhatsApp recipient"

        digits = re.sub(r"\D", "", recipient)

        if not 8 <= len(digits) <= 15:
            return "invalid WhatsApp recipient"

    return None
