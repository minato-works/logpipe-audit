"""Allow `python -m logpipe_audit` as well as the console script."""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
