"""Console-script entry point: replace this process with the binary."""

import os
import sys

from . import _find_binary


def main() -> None:
    try:
        binary = _find_binary()
    except FileNotFoundError as exc:
        print(f"zjail: {exc}", file=sys.stderr)
        raise SystemExit(127)
    os.execv(binary, [binary, *sys.argv[1:]])
