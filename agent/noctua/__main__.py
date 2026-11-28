"""Allow `python -m noctua ...` invocation."""

import sys

from noctua.cli import main

if __name__ == "__main__":
    sys.exit(main())
