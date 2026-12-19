"""python -m conformance  ->  command line runner."""

import asyncio
import sys

from .cli import main, parse_args

try:
    sys.exit(asyncio.run(main(parse_args())))
except KeyboardInterrupt:
    sys.exit(130)
