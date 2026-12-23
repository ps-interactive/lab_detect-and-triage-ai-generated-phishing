#!/usr/bin/env python3
"""Move every message marked malicious in results/verdicts.csv into quarantine.

python3 contain.py --dry-run    show what would move
python3 contain.py              move it
"""
import csv
import mailbox
import sys

from labmail import MAILDIR, QUARANTINE, RESULTS, load_messages


def main():
    verdicts = RESULTS / "verdicts.csv"
    if not verdicts.exists():
        sys.exit("No verdicts yet. Run: python3 triage.py --verdicts <IDs>")
    with verdicts.open(encoding="utf-8") as handle:
        malicious = [row["report_id"] for row in csv.DictReader(handle) if row["verdict"] == "malicious"]

    dry_run = "--dry-run" in sys.argv[1:]
    messages = load_messages()
    inbox = mailbox.Maildir(MAILDIR, create=False)
    quarantine = mailbox.Maildir(QUARANTINE, create=True)
    for report_id in malicious:
        if report_id not in messages:
            print(f"{report_id}  not in the mailbox (already moved?)")
            continue
        key, msg = messages[report_id]
        if not dry_run:
            quarantine.add(inbox.get_bytes(key))
            inbox.remove(key)
        print(f"{report_id}  {'would move' if dry_run else 'moved'}  {msg['Subject']}")

    print(f"\nMailbox: {len(load_messages())} messages   Quarantine: {len(load_messages(QUARANTINE))} messages")


if __name__ == "__main__":
    main()
