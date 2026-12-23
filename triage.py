#!/usr/bin/env python3
"""Triage the whole batch on infrastructure signals instead of wording.

python3 triage.py                              show the signals for every message
python3 triage.py --verdicts RPT-01 RPT-02     record those IDs as malicious (the rest as benign)
"""
import re
import sys

from labmail import RESULTS, answer_key, domain_of, load_messages, lookup


def signals(msg):
    """Collect the facts about one message that do not depend on its wording."""
    auth = str(msg["Authentication-Results"])
    reply_to = domain_of(msg["Reply-To"])
    return {
        "sender": domain_of(msg["From"]),
        "spf": re.search(r"\bspf=(\w+)", auth).group(1),
        "dkim": re.search(r"\bdkim=(\w+)", auth).group(1),
        "dmarc": re.search(r"\bdmarc=(\w+)", auth).group(1),
        "sender_age": lookup(domain_of(msg["From"]))["age_days"],
        "reply_to_age": lookup(reply_to)["age_days"] if reply_to else None,
    }


def red_flags(m):
    """Return a list of reasons to distrust the message. m comes from signals()."""
    flags = []
    # YOUR CODE: add a reason to flags for each warning sign.

    return flags


def show():
    print(f"{'ID':8}{'SPF':6}{'DKIM':6}{'DMARC':7}{'AGE':>6}  {'SENDER DOMAIN':32}RED FLAGS")
    for report_id, (_, msg) in load_messages().items():
        m = signals(msg)
        print(f"{report_id:8}{m['spf']:6}{m['dkim']:6}{m['dmarc']:7}{m['sender_age']:>6}  "
              f"{m['sender']:32}{', '.join(red_flags(m)) or '-'}")


def record(chosen):
    ids = list(load_messages())
    unknown = chosen - set(ids)
    if unknown:
        sys.exit(f"Not in the mailbox: {', '.join(sorted(unknown))}")
    truth = answer_key()
    RESULTS.mkdir(exist_ok=True)
    lines = ["report_id,verdict"]
    wrong = 0
    for report_id in ids:
        verdict = "malicious" if report_id in chosen else "benign"
        right = (report_id in chosen) == (report_id in truth)
        wrong += not right
        lines.append(f"{report_id},{verdict}")
        print(f"{report_id}  {verdict:10} {'MATCH' if right else 'NO MATCH'}")
    (RESULTS / "verdicts.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{len(ids) - wrong} of {len(ids)} verdicts match. Saved to results/verdicts.csv")


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        show()
    elif args[0] == "--verdicts" and len(args) > 1:
        record({a.upper().strip(",") for a in args[1:]})
    else:
        sys.exit(__doc__)
