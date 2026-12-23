#!/usr/bin/env python3
"""Print everything inside one reported message: headers and every body part.

Usage: python3 show_message.py RPT-10
"""
import sys
import textwrap

from labmail import load_messages

WIDTH = 80


def show(text, indent=""):
    """Print text with long lines wrapped, without splitting words or addresses."""
    for line in str(text).splitlines():
        print(textwrap.fill(line, WIDTH, subsequent_indent=indent,
                            break_long_words=False, break_on_hyphens=False))


if len(sys.argv) != 2:
    sys.exit(__doc__)
messages = load_messages()
report_id = sys.argv[1].upper()
if report_id not in messages:
    sys.exit(f"{report_id} is not in the mailbox")

msg = messages[report_id][1]
for name in ("Authentication-Results", "From", "Reply-To", "To", "Date", "Subject"):
    if msg[name]:
        show(f"{name}: {msg[name]}", indent="    ")
for part in msg.walk():
    if not part.is_multipart():
        print(f"\n----- {part.get_content_type()} -----")
        show(part.get_content())
        print()
