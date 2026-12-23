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

# Colours, font and logo come from the Cratewren brand kit; all are served locally.
PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><title>Reported phishing queue</title>
<link rel="icon" href="/static/brand/icon.svg">
<style>
@font-face{font-family:Archivo;src:url("/static/brand/Archivo.ttf") format("truetype");font-weight:100 900}
:root{color-scheme:only light;--primary:#C4540F;--secondary:#23313F;--accent:#2BB3A3;--dark:#1C232B;--light:#F3F5F7;--line:#D5DBE1}
body{margin:0;font-family:Archivo,sans-serif;font-size:18px;color:var(--dark);background:var(--light)}
header{display:flex;align-items:center;justify-content:space-between;gap:1rem;padding:.6rem 2rem;
background:var(--secondary);border-bottom:4px solid var(--primary);color:#fff}
header img{height:60px;display:block}
header span{font-size:16px;letter-spacing:.04em}
main{margin:1.5rem 2rem 2rem}
h1{margin:0 0 .25rem;font-size:30px;color:var(--secondary)}
h2{margin:1.5rem 0 .5rem;font-size:22px;color:var(--secondary)}
p{margin:.25rem 0 1rem}
a{color:#9A410B;font-weight:600}
table{width:100%;border-collapse:collapse;background:#fff;box-shadow:0 1px 3px rgba(28,35,43,.18)}
th,td{padding:.45rem .7rem;text-align:left;border-bottom:1px solid var(--line)}
th{background:var(--secondary);color:#fff;font-weight:600}
table.list tbody tr:nth-child(even){background:#F8F9FB}
table.list tbody tr:hover{background:#E6F6F4}
table.headers th{width:14rem;background:#E9EDF1;color:var(--secondary);vertical-align:top}
table.headers td{overflow-wrap:anywhere}
pre{background:#fff;border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:4px;
padding:1rem;white-space:pre-wrap;font-size:17px}
</style>
<header><img src="/static/brand/logo.svg" alt="Cratewren Logistics"><span>Security Operations</span></header>
<main>
"""

LIST = PAGE + """<h1>Reported phishing queue</h1><p>{{ rows|length }} messages</p>
<table class="list"><thead><tr><th>ID</th><th>From</th><th>Subject</th><th>SPF</th><th>DKIM</th><th>DMARC</th><th>Sender domain age</th></tr></thead>
<tbody>{% for r in rows %}<tr><td><a href="/message/{{ r.id }}">{{ r.id }}</a></td><td>{{ r.sender }}</td><td>{{ r.subject }}</td>
<td>{{ r.spf }}</td><td>{{ r.dkim }}</td><td>{{ r.dmarc }}</td><td>{{ r.age }}</td></tr>{% endfor %}</tbody></table>"""

DETAIL = PAGE + """<p><a href="/">Back to queue</a></p><h1>{{ r.id }}: {{ r.subject }}</h1>
<table class="headers">{% for k, v in headers %}<tr><th>{{ k }}</th><td>{{ v }}</td></tr>{% endfor %}</table>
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
