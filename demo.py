"""Single usage demo for pysandboxing.

Run:
    python demo.py
"""

import os


def main():
    # Demo mode: raise exceptions instead of exiting the process.
    os.environ.setdefault("PYSANDBOX_STRICT_EXIT", "0")
    os.environ.setdefault("PYSANDBOX_TIMEOUT", "6")

    import pysandboxing.sandbox  # noqa: F401

    import math

    print("Allowed import works:", math.sqrt(16))

    try:
        import subprocess  # blocked by sandbox
    except Exception as exc:
        print("Blocked import caught:", type(exc).__name__)


if __name__ == "__main__":
    main()

