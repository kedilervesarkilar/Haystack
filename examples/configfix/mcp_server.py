"""The project as a stdio MCP server: `python -m examples.configfix.mcp_server`."""

from haystack_assure.mcp.server import serve

from .world import make_world

if __name__ == "__main__":
    serve(make_world(), name="project-files")
