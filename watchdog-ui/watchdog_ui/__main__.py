"""Allow running via `python3 -m watchdog_ui`."""

import sys

from .app import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
