"""Print one part of the test files named on stdin, one per line.

    git ls-files 'tests/**/test_*.py' | python .github/scripts/part.py 2/3

Every third file, starting at the second. Neighbours in the list are often equally slow, so
this spreads them. Each file is in exactly one part (tests/unit/test_ci_parts.py).
"""
from __future__ import annotations

import sys


def main() -> None:
    which, _, count = sys.argv[1].partition("/")
    if not (which.isdigit() and count.isdigit() and 1 <= int(which) <= int(count)):
        sys.exit(f"not a part: {sys.argv[1]}")
    chosen = sorted(set(sys.stdin.read().split()))[int(which) - 1::int(count)]
    if not chosen:
        sys.exit(f"part {sys.argv[1]} is empty")
    sys.stdout.reconfigure(newline="\n")  # no CRLF on Windows: paths go through $(cat ...)
    print("\n".join(chosen))


if __name__ == "__main__":
    main()
