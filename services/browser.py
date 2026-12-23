#!/usr/bin/env python3
"""Read-only browser for the reported-phishing queue.

Shows plain-text bodies only. Message HTML is never rendered and links are not
clickable.
"""
import json
import mailbox
import re
import urllib.request
from email import message_from_bytes, policy
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path

from flask import Flask, abort, render_template_string

MAILDIR = Path.home() / "Maildir"
LOOKUP = "http://127.0.0.1:8081/lookup/"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
app = Flask(__name__)

PAGE = """<!doctype html><meta charset="utf-8"><title>Reported phishing queue</title>
<style>body{font-family:sans-serif;margin:2rem;font-size:18px}table{border-collapse:collapse}
td,th{border:1px solid #bbb;padding:.35rem .6rem;text-align:left}
pre{background:#f4f4f4;padding:1rem;white-space:pre-wrap;font-size:17px}</style>
"""

LIST = PAGE + """<h1>Reported phishing queue</h1><p>{{ rows|length }} messages</p>
<table><tr><th>ID</th><th>From</th><th>Subject</th><th>SPF</th><th>DKIM</th><th>DMARC</th><th>Sender domain age</th></tr>
{% for r in rows %}<tr><td><a href="/message/{{ r.id }}">{{ r.id }}</a></td><td>{{ r.sender }}</td><td>{{ r.subject }}</td>
<td>{{ r.spf }}</td><td>{{ r.dkim }}</td><td>{{ r.dmarc }}</td><td>{{ r.age }}</td></tr>{% endfor %}</table>"""

DETAIL = PAGE + """<p><a href="/">Back to queue</a></p><h1>{{ r.id }}: {{ r.subject }}</h1>
<table>{% for k, v in headers %}<tr><th>{{ k }}</th><td>{{ v }}</td></tr>{% endfor %}</table>
<h2>Domain registration</h2>{% for d in domains %}<pre>{{ d }}</pre>{% endfor %}
<h2>Message text</h2><pre>{{ body }}</pre>"""


def lookup(domain):
    try:
        with OPENER.open(LOOKUP + domain, timeout=3) as response:
            return json.load(response)
    except (OSError, ValueError):
        return None


def domain_of(header):
    return parseaddr(str(header or ""))[1].rpartition("@")[2].lower()


def queue():
    messages = {}
    box = mailbox.Maildir(MAILDIR, create=False)
    for key in box.keys():
        msg = message_from_bytes(box.get_bytes(key), policy=policy.default)
        if msg["X-Report-ID"]:
            messages[str(msg["X-Report-ID"])] = msg
    return dict(sorted(messages.items()))


def summary(report_id, msg):
    auth = str(msg["Authentication-Results"] or "")
    result = {m: (re.search(rf"\b{m}=(\w+)", auth) or [None, "missing"])[1] for m in ("spf", "dkim", "dmarc")}
    record = lookup(domain_of(msg["From"]))
    age = f"{record['age_days']} days" if record else "unknown"
    return dict(result, id=report_id, sender=str(msg["From"]), subject=str(msg["Subject"]), age=age)


@app.route("/")
def index():
    messages = queue()
    ordered = sorted(messages.items(), key=lambda item: parsedate_to_datetime(str(item[1]["Date"])), reverse=True)
    return render_template_string(LIST, rows=[summary(i, m) for i, m in ordered])


@app.route("/message/<report_id>")
def message(report_id):
    msg = queue().get(report_id)
    if msg is None:
        abort(404)
    names = ("From", "Reply-To", "To", "Date", "Subject", "Return-Path", "Authentication-Results")
    headers = [(n, str(msg[n])) for n in names if msg[n]]
    wanted = dict.fromkeys(filter(None, (domain_of(msg["From"]), domain_of(msg["Reply-To"]))))
    domains = [json.dumps(lookup(d) or {"domain": d, "error": "no record"}, indent=2) for d in wanted]
    part = msg.get_body(preferencelist=("plain",))
    return render_template_string(DETAIL, r=summary(report_id, msg), headers=headers, domains=domains,
                                  body=part.get_content() if part else "(no plain-text part)")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
