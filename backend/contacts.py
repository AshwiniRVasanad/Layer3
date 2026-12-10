"""
The contact book (owner: Member 3).

On a published site every user has their OWN contacts, stored as data, never in code.
Contacts reach the book in exactly four ways, all started by the USER in the website:
    1. typing one in            -> ContactBook.add(...)
    2. importing a .vcf file    -> import_vcard(text)  -> user reviews -> add_many(...)
    3. importing a CSV file     -> import_csv(text)    -> user reviews -> add_many(...)
    4. "Import from Google"     -> Google People API   -> user reviews -> add_many(...)   (stretch)

SECURITY RULE: the agent can only LOOK UP contacts (find_contact). There is no tool
that adds one, so nothing written in an email can create a trusted address.

A contact is {"id", "name", "email", "whatsapp", "source"}. Emails are stored in lower
case, numbers as digits only. The file is plain JSON ({"contacts": [...]}).
"""
import csv
import io
import json
import os
import re
import uuid

EMAIL_RE = re.compile(r"^[^@\s<>,;\"']+@[^@\s<>,;\"']+\.[^@\s<>,;\"']+$")
MAX_IMPORT_CHARS = 1_000_000


def _digits(value):
    return re.sub(r"\D", "", str(value or ""))


def _validate(name, email, whatsapp):
    name = " ".join(str(name or "").split())

    if not name or len(name) > 100:
        raise ValueError("Name must contain 1 to 100 characters.")

    email = str(email or "").strip().lower()

    if email:
        if len(email) > 254 or not EMAIL_RE.fullmatch(email):
            raise ValueError("Invalid email address.")

    whatsapp = _digits(whatsapp)

    if whatsapp and not (8 <= len(whatsapp) <= 15):
        raise ValueError("WhatsApp number must contain 8 to 15 digits.")

    if not email and not whatsapp:
        raise ValueError("At least one email or WhatsApp number is required.")

    return name, email, whatsapp


class ContactBook:
    def __init__(self, path=None):
        """path=None keeps everything in memory (tests, mock mode)."""
        self.path = path
        self._items = []
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self._items = json.load(f).get("contacts", [])

    # ----- GIVEN -----------------------------------------------------------
    def list(self):
        return sorted((dict(c) for c in self._items), key=lambda c: c["name"].lower())

    def _save(self):
        if not self.path:
            return
        folder = os.path.dirname(self.path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump({"contacts": self._items}, f, indent=2, ensure_ascii=False)

    # ----- YOURS -----------------------------------------------------------
    def add(self, name, email="", whatsapp="", source="manual"):
        name, email, whatsapp = _validate(name, email, whatsapp)

        for contact in self._items:
            if email and contact.get("email", "").lower() == email:
                return dict(contact)

            if whatsapp and _digits(contact.get("whatsapp", "")) == whatsapp:
                return dict(contact)

        contact = {
            "id": uuid.uuid4().hex[:8],
            "name": name,
            "email": email,
            "whatsapp": whatsapp,
            "source": source
        }

        self._items.append(contact)
        self._save()

        return dict(contact)

    def remove(self, contact_id):
        """Delete by id, save, and return True if found."""
        for contact in self._items:
            if contact["id"] == contact_id:
                self._items.remove(contact)
                self._save()
                return True

        return False

    def find(self, query):
        """Find contacts using spoken-name prefix matching."""
        words = str(query or "").lower().split()

        if not words:
            return []

        matches = []

        for contact in self._items:
            name_words = contact["name"].lower().split()

            if all(
                any(name_word.startswith(word) for name_word in name_words)
                for word in words
            ):
                matches.append(dict(contact))

        exact = [
            c for c in matches
            if c["name"].lower() == " ".join(words)
        ]

        others = [
            c for c in matches
            if c["name"].lower() != " ".join(words)
        ]

        return exact + sorted(others, key=lambda c: c["name"].lower())

    def emails(self):
        """Return all stored email addresses."""
        return {
            c["email"].lower()
            for c in self._items
            if c.get("email")
        }

    def numbers(self):
        """Return all stored WhatsApp numbers as digits only."""
        return {
            _digits(c["whatsapp"])
            for c in self._items
            if c.get("whatsapp")
        }

    def add_many(self, candidates, source="import"):
        """Add valid reviewed candidates and skip invalid ones."""
        added = []

        for candidate in candidates:
            try:
                contact = self.add(
                    candidate.get("name", ""),
                    candidate.get("email", ""),
                    candidate.get("whatsapp", ""),
                    source=source
                )
                added.append(contact)
            except ValueError:
                continue

        return added


def import_vcard(text):
    """Parse VCF text and return validated contact candidates only."""
    if len(text) > MAX_IMPORT_CHARS:
        raise ValueError("file too large")

    candidates = []
    cards = re.split(
        r"(?im)^BEGIN:VCARD\s*$",
        text
    )

    for block in cards[1:]:
        end = re.search(r"(?im)^END:VCARD\s*$", block)

        if not end:
            continue

        card = block[:end.start()]

        name = ""
        email = ""
        whatsapp = ""

        for line in card.splitlines():
            if ":" not in line:
                continue

            property_name, value = line.split(":", 1)

            property_name = property_name.split(";")[0]
            property_name = property_name.split(".")[-1].upper()

            if property_name == "FN" and not name:
                name = value.strip()

            elif property_name == "EMAIL" and not email:
                email = value.strip()

            elif property_name == "TEL" and not whatsapp:
                whatsapp = value.strip()

        try:
            name, email, whatsapp = _validate(
                name, email, whatsapp
            )

            candidates.append({
                "name": name,
                "email": email,
                "whatsapp": whatsapp
            })

        except ValueError:
            continue

    return candidates


def import_csv(text):
    """Parse CSV and return valid contact candidates without adding them."""
    if len(text) > MAX_IMPORT_CHARS:
        raise ValueError("file too large")
    if not text.strip():
        return []

    reader = csv.DictReader(io.StringIO(text))

    if not reader.fieldnames:
        return []

    headers = {
        str(header or "").strip().lower(): header
        for header in reader.fieldnames
    }

    name_key = headers.get("name") or headers.get("full name")
    email_key = headers.get("email") or headers.get("e-mail")
    whatsapp_key = (
        headers.get("whatsapp")
        or headers.get("phone")
        or headers.get("mobile")
    )

    if not name_key:
        return []

    candidates = []

    for row in reader:
        try:
            name, email, whatsapp = _validate(
                row.get(name_key, ""),
                row.get(email_key, "") if email_key else "",
                row.get(whatsapp_key, "") if whatsapp_key else ""
            )

            candidates.append({
                "name": name,
                "email": email,
                "whatsapp": whatsapp
            })

        except ValueError:
            continue

    return candidates
    # TODO: implement this (read the docstring above)
    return []