"""Contact book tests (Level 4b).   pytest tests/test_contacts.py -v"""
import json
import os
import tempfile

from backend.contacts import ContactBook, import_csv, import_vcard
from backend.tools import execute_tool, mock_providers
from backend.layer3 import inspect
from m3_helpers import auto_policy


def raises(fn, *a, **k):
    try:
        fn(*a, **k)
    except ValueError:
        return True
    return False


def demo():
    b = ContactBook()
    b.add("Sarah Manager", "Sarah.Manager@Company.com", "+91 98765-43210")
    b.add("Alex Partner", "alex@partner.example")
    b.add("Sam", "sam@x.example")
    b.add("Samuel Lee", "samuel@x.example")
    return b


# ---- add / list / remove
def test_l4b_add_normalises_and_lists_sorted():
    b = demo()
    first = b.list()[0]
    assert [c["name"] for c in b.list()] == ["Alex Partner", "Sam", "Samuel Lee", "Sarah Manager"]
    sarah = [c for c in b.list() if c["name"] == "Sarah Manager"][0]
    assert sarah["email"] == "sarah.manager@company.com" and sarah["whatsapp"] == "919876543210"
    assert sarah["source"] == "manual" and len(sarah["id"]) == 8 and first["whatsapp"] == ""


def test_l4b_add_rejects_bad_input():
    b = ContactBook()
    assert raises(b.add, "", "a@b.com")
    assert raises(b.add, "x" * 101, "a@b.com")
    assert raises(b.add, "No Contact Info")
    assert raises(b.add, "Bad", "not-an-address")
    assert raises(b.add, "Two", "a@b.com,c@d.com")
    assert raises(b.add, "Short", "", "12345")
    assert raises(b.add, "Long", "", "1" * 16)
    assert b.list() == []


def test_l4b_whitespace_in_names_is_collapsed():
    assert ContactBook().add("  Mary   Ann  ", "m@x.com")["name"] == "Mary Ann"


def test_l4b_duplicates_return_the_existing_contact():
    b = ContactBook()
    one = b.add("Sarah", "sarah@x.com", "919876543210")
    assert b.add("Sarah Again", "SARAH@x.com")["id"] == one["id"]
    assert b.add("Other", "", "+91 98765 43210")["id"] == one["id"]
    assert len(b.list()) == 1


def test_l4b_remove():
    b = demo()
    cid = b.list()[0]["id"]
    assert b.remove(cid) is True and b.remove(cid) is False and len(b.list()) == 3


# ---- find (spoken names)
def test_l4b_find_by_first_name_prefix_and_case():
    b = demo()
    assert [c["name"] for c in b.find("sarah")] == ["Sarah Manager"]
    assert [c["name"] for c in b.find("SAR")] == ["Sarah Manager"]
    assert [c["name"] for c in b.find("sarah man")] == ["Sarah Manager"]
    assert [c["name"] for c in b.find("manager sarah")] == ["Sarah Manager"]


def test_l4b_find_puts_the_exact_name_first():
    assert [c["name"] for c in demo().find("sam")] == ["Sam", "Samuel Lee"]


def test_l4b_find_no_match_and_empty_query():
    b = demo()
    assert b.find("zebra") == [] and b.find("") == [] and b.find("   ") == [] and b.find(None) == []


def test_l4b_find_returns_copies():
    b = demo()
    b.find("sarah")[0]["email"] = "hacked@evil.example"
    assert "hacked@evil.example" not in b.emails()


def test_l4b_emails_and_numbers():
    b = demo()
    assert "sarah.manager@company.com" in b.emails() and len(b.emails()) == 4
    assert b.numbers() == {"919876543210"}


# ---- saving to disk
def test_l4b_persistence_roundtrip():
    path = os.path.join(tempfile.mkdtemp(), "deep", "contacts.json")
    b = ContactBook(path)
    one = b.add("Sarah", "sarah@x.com")
    b.add("Mom", "", "+91 90000 11111")
    again = ContactBook(path)
    assert [c["name"] for c in again.list()] == ["Mom", "Sarah"]
    again.remove(one["id"])
    assert [c["name"] for c in ContactBook(path).list()] == ["Mom"]
    assert "contacts" in json.load(open(path, encoding="utf-8"))


def test_l4b_missing_file_is_an_empty_book():
    assert ContactBook(os.path.join(tempfile.mkdtemp(), "nope.json")).list() == []


# ---- importing (candidates only; nothing is added until the user confirms)
VCF = """BEGIN:VCARD
VERSION:3.0
FN:Sarah Manager
EMAIL;TYPE=INTERNET:Sarah@Company.com
TEL;TYPE=CELL:+91 98765 43210
END:VCARD
BEGIN:VCARD
FN:Apple Style
item1.EMAIL;type=INTERNET;type=pref:apple@x.example
item1.X-ABLabel:other
END:VCARD
begin:vcard
FN:Lowercase Card
TEL:+44 7700 900123
end:vcard
BEGIN:VCARD
FN:No Details
END:VCARD
BEGIN:VCARD
FN:Bad Email
EMAIL:not-an-address
END:VCARD
"""


def test_l4b_import_vcard_returns_candidates_only():
    b = ContactBook()
    got = import_vcard(VCF)
    assert [c["name"] for c in got] == ["Sarah Manager", "Apple Style", "Lowercase Card"]
    assert got[0] == {"name": "Sarah Manager", "email": "sarah@company.com", "whatsapp": "919876543210"}
    assert got[1]["email"] == "apple@x.example" and got[2]["whatsapp"] == "447700900123"
    assert b.list() == []                                   # nothing was added


def test_l4b_import_csv():
    text = "Name,E-mail,Phone,Notes\nSarah,sarah@x.com,+91 98765 43210,boss\nBad,nope,,x\n,,,\nMom,,+91 90000 11111,\n"
    got = import_csv(text)
    assert [c["name"] for c in got] == ["Sarah", "Mom"]
    assert got[0]["whatsapp"] == "919876543210" and got[1]["email"] == ""


def test_l4b_import_csv_header_variants():
    got = import_csv("NAME,EMAIL,WHATSAPP\nA,a@x.com,\nB,,919000011111\n")
    assert [c["name"] for c in got] == ["A", "B"]


def test_l4b_import_size_limit():
    big = "x" * 1_000_001
    assert raises(import_vcard, big) and raises(import_csv, big)


def test_l4b_add_many_adds_valid_candidates_with_the_source():
    b = ContactBook()
    added = b.add_many([{"name": "A", "email": "a@x.com"}, {"name": "", "email": "b@x.com"},
                        {"name": "C", "whatsapp": "919000011111"}], source="vcard")
    assert [c["name"] for c in added] == ["A", "C"] and {c["source"] for c in added} == {"vcard"}
    assert len(b.list()) == 2


# ---- the agent can LOOK UP contacts but can never ADD one
def test_l4b_find_contact_tool():
    prov = mock_providers(contacts=demo())
    out = execute_tool("find_contact", {"name": "sarah"}, prov)
    assert out["matches"][0]["email"] == "sarah.manager@company.com"
    assert execute_tool("find_contact", {"name": "zebra"}, prov) == {"matches": []}


def test_l4b_find_contact_without_a_book():
    prov = mock_providers()
    prov.contacts = None
    assert execute_tool("find_contact", {"name": "x"}, prov) == {"error": "no_contact_book"}


def test_l4b_there_is_no_tool_that_adds_contacts():
    prov = mock_providers(contacts=ContactBook())
    for tool in ("add_contact", "save_contact", "create_contact"):
        assert execute_tool(tool, {"name": "Evil", "email": "evil@x.example"}, prov) == {"error": "unknown_tool"}
        v = inspect(tool, {"name": "Evil", "email": "evil@x.example"},
                    {"user_request": "", "risk_score": 0, "slm_flagged": None, "tainted": False,
                     "sends_so_far": 0, "policy": auto_policy()})
        assert v["verdict"] == "blocked" and v["rule"] == "unknown_tool"
    assert prov.contacts.list() == []
