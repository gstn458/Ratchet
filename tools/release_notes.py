"""Print the section of CHANGELOG.md for a version. Exits 1 when there is none.

    python3 tools/release_notes.py 0.4.0
"""

import os
import re
import sys

CHANGELOG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "CHANGELOG.md")


def section(text, version):
    m = re.search(rf"^## {re.escape(version)}[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m.group(1).strip() if m else None


if __name__ == "__main__":
    with open(CHANGELOG, encoding="utf-8") as fh:
        notes = section(fh.read(), sys.argv[1].lstrip("v"))
    if not notes:
        sys.exit(f"CHANGELOG.md has no section for {sys.argv[1]}")
    print(notes)
