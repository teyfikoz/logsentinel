"""MCP server for LogSentinel — log anomaly detection tool."""
from mcp.server.fastmcp import FastMCP
from . import LogSentinel

mcp = FastMCP("logsentinel")
_sentinel = LogSentinel()


@mcp.tool()
def analyze_log(message: str, level: str = "INFO", component: str = "app") -> dict:
    """Analyze a log message for anomalies and root cause hints."""
    return _sentinel.analyze(message, level, component)


@mcp.tool()
def analyze_logs_batch(messages: list) -> list:
    """Analyze a batch of log messages."""
    return _sentinel.analyze_batch(messages)


if __name__ == "__main__":
    mcp.run(transport="stdio")
