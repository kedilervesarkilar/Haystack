"""The requirements database as a stdio MCP server: `python -m examples.reqreview.mcp_server`.

`--without TOOL` leaves a tool out, for example the one an agent would submit its result
through, so that its answer has to be given in text.
"""

import argparse

from haystack_assure.mcp.server import serve

from .corpus import make_corpus_world
from .world import make_world

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--without", action="append", default=[], metavar="TOOL")
    parser.add_argument(
        "--corpus",
        action="store_true",
        help="serve the 8-requirement SR-201..SR-208 automotive corpus instead of SR-101..SR-104",
    )
    args = parser.parse_args()
    factory = make_corpus_world if args.corpus else make_world
    tools = {name: tool for name, tool in factory().items() if name not in args.without}
    serve(tools, name="requirements-db")
