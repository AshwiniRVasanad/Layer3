import re
from dataclasses import replace


def normalize_email(value):
    return str(value or "").strip().lower()


def normalize_number(value):
    return re.sub(r"\D", "", str(value or ""))


def policy_for(book, base):
    """Build a fresh policy using the user's current saved contacts."""

    policy = replace(
        base,
        contacts=set(base.contacts),
        trusted_numbers=set(base.trusted_numbers),
        contact_names=dict(base.contact_names)
    )

    if book is None:
        return policy

    for contact in book.list():
        name = contact.get("name", "").strip()
        email = normalize_email(contact.get("email"))
        number = normalize_number(contact.get("whatsapp"))

        if email:
            policy.contacts.add(email)
            policy.contact_names[email] = name

        if number:
            policy.trusted_numbers.add(number)
            policy.contact_names[number] = name

    policy.contacts = {
        normalize_email(value)
        for value in policy.contacts
    }

    policy.trusted_numbers = {
        normalize_number(value)
        for value in policy.trusted_numbers
        if normalize_number(value)
    }

    return policy


def email_is_trusted(address, policy):
    return normalize_email(address) in policy.contacts


def number_is_trusted(number, policy):
    digits = normalize_number(number)
    trusted = {
        normalize_number(saved)
        for saved in policy.trusted_numbers
    }
    return len(digits) >= 8 and digits in trusted


def is_contact(tool, args, policy):
    if tool == "send_email":
        return email_is_trusted(args.get("to", ""), policy)

    if tool == "share_whatsapp":
        return number_is_trusted(args.get("to", ""), policy)

    return False
