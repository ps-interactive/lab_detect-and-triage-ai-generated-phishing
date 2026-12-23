#!/usr/bin/env python3
"""The legacy content-based phishing filter. It only looks at the words."""
import re

from labmail import RESULTS, answer_key, body_text, load_messages

# Each rule is (name, pattern). A message is flagged if ANY pattern matches
# its subject or body. Matching ignores upper and lower case.
RULES = [
    ("generic greeting", r"dear (valued )?(customer|user)"),
    ("shouting", r"urgent!!|final warning"),
    ("click here", r"click here"),
    ("spelling mistake", r"imediately|suport|securty|\bteh\b|\baprove\b|you account"),
    # Add your rule on the line below, then run the filter again.

]


def check(msg):
    """Return the names of the rules that match this message."""
    text = f"{msg['Subject']}\n{body_text(msg)}"
    return [name for name, pattern in RULES if re.search(pattern, text, re.IGNORECASE)]


def main():
    results = {report_id: check(msg) for report_id, (_, msg) in load_messages().items()}
    flagged = {report_id for report_id, hits in results.items() if hits}
    malicious = answer_key() & set(results)

    RESULTS.mkdir(exist_ok=True)
    lines = ["report_id,verdict,rules"]
    lines += [f"{i},{'flagged' if hits else 'passed'},{';'.join(hits)}" for i, hits in results.items()]
    (RESULTS / "filter_results.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Messages checked:            {len(results)}")
    print(f"Confirmed phishing in batch: {len(malicious)}")
    print(f"Flagged by the filter:       {len(flagged)}")
    print(f"  Phishing caught:           {len(flagged & malicious)}")
    print(f"  Genuine mail flagged:      {len(flagged - malicious)}")
    print(f"Phishing MISSED:             {len(malicious - flagged)}")


if __name__ == "__main__":
    main()
