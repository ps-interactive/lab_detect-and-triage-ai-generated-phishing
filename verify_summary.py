#!/usr/bin/env python3
"""Check each claim in the AI summary against the raw messages."""
import json
import re

from labmail import LAB_DIR, RESULTS, body_text, domain_of, load_messages, resolve


def holds(claim, messages):
    if claim["check"] == "count":
        return len(messages) == claim["expected"]
    msg = messages[claim["message"]][1]
    if claim["check"] == "header":
        return claim["expected"] in str(msg["Authentication-Results"])
    if claim["check"] == "body":
        return claim["expected"] in body_text(msg)
    if claim["check"] == "resolves":  # does any link in the message lead to this address?
        hosts = re.findall(r"https?://([^/\s]+)", body_text(msg))
        return any(resolve(host) == claim["expected"] for host in hosts)
    if claim["check"] == "sender":
        return domain_of(msg["From"]) == claim["expected"]
    raise ValueError(f"unknown check: {claim['check']}")


def main():
    messages = load_messages()
    claims = json.loads((LAB_DIR / "claims.json").read_text(encoding="utf-8"))
    lines = [f"{c['id']}. {'MATCH   ' if holds(c, messages) else 'NO MATCH'}  {c['claim']}" for c in claims]
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "summary_check.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
