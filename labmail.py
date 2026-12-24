"""Shared helpers for the lab scripts: read the mailbox and query the domain lookup."""
import json
import mailbox
import urllib.error
import urllib.request
from email import message_from_bytes, policy
from email.utils import parseaddr
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
MAILDIR = Path.home() / "Maildir"
QUARANTINE = LAB_DIR / "quarantine"
RESULTS = LAB_DIR / "results"
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def load_messages(folder=MAILDIR):
    """Return {report ID: (maildir key, message)} in report ID order."""
    box = mailbox.Maildir(folder, create=False)
    found = {}
    for key in box.keys():
        msg = message_from_bytes(box.get_bytes(key), policy=policy.default)
        if msg["X-Report-ID"]:
            found[str(msg["X-Report-ID"])] = (key, msg)
    return dict(sorted(found.items()))


def domain_of(header):
    """'Name <a@example.com>' -> 'example.com' (empty string if there is no address)."""
    return parseaddr(str(header or ""))[1].rpartition("@")[2].lower()


def body_text(msg):
    part = msg.get_body(preferencelist=("plain",))
    return part.get_content() if part else ""


def lookup(domain):
    """Registration record for a domain, including 'age_days'."""
    with _OPENER.open("http://127.0.0.1:8081/lookup/" + domain, timeout=5) as response:
        return json.load(response)


def resolve(host):
    """IP address of a host name, or None if it has no address record."""
    try:
        with _OPENER.open("http://127.0.0.1:8081/resolve/" + host, timeout=5) as response:
            return json.load(response)["address"]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def answer_key():
    return set(json.loads((LAB_DIR / "data" / "answer_key.json").read_text(encoding="utf-8"))["malicious"])
