"""The requirements database as a stdio MCP server: `python -m examples.reqreview.mcp_server`.

`--without TOOL` leaves a tool out, for example the one an agent would submit its result
through, so that its answer has to be given in text.
"""

import argparse

from haystack_assure.mcp.server import serve

from .world import make_world

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--without", action="append", default=[], metavar="TOOL")
    args = parser.parse_args()
    tools = {name: tool for name, tool in make_world().items() if name not in args.without}
    serve(tools, name="requirements-db")
