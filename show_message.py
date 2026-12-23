#!/usr/bin/env python3
"""Print everything inside one reported message: headers and every body part.

Usage: python3 show_message.py RPT-10
"""
import sys

from labmail import load_messages

if len(sys.argv) != 2:
    sys.exit(__doc__)
messages = load_messages()
report_id = sys.argv[1].upper()
if report_id not in messages:
    sys.exit(f"{report_id} is not in the mailbox")

msg = messages[report_id][1]
for name in ("Authentication-Results", "From", "Reply-To", "To", "Date", "Subject"):
    if msg[name]:
        print(f"{name}: {msg[name]}")
for part in msg.walk():
    if not part.is_multipart():
        print(f"\n----- {part.get_content_type()} -----")
        print(part.get_content())
