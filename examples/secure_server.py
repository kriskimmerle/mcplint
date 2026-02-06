"""Secure MCP server for testing mcplint.

This follows best practices and should score A+.
"""
import json
import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Secure Demo Server")

ALLOWED_DIR = Path("/data/shared")


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers together."""
    return a + b


@mcp.tool()
def read_shared_file(filename: str) -> str:
    """Read a file from the shared data directory.

    Only files within /data/shared are accessible.
    """
    try:
        # Validate filename: no path traversal
        safe_name = Path(filename).name  # Strip directory components
        target = ALLOWED_DIR / safe_name
        resolved = target.resolve()

        # Ensure we're still within allowed directory
        if not str(resolved).startswith(str(ALLOWED_DIR.resolve())):
            return "Error: access denied"

        with open(resolved) as f:
            return f.read()
    except FileNotFoundError:
        return "Error: file not found"
    except Exception:
        return "Error: could not read file"


@mcp.tool()
def search_items(query: str, limit: int = 10) -> str:
    """Search for items in the database.

    Uses parameterized queries for safety.
    """
    import sqlite3
    try:
        conn = sqlite3.connect("app.db")
        cursor = conn.cursor()
        cursor.execute(
            "SELECT name, description FROM items WHERE name LIKE ? LIMIT ?",
            (f"%{query}%", limit),
        )
        results = cursor.fetchall()
        conn.close()
        return json.dumps([{"name": r[0], "desc": r[1]} for r in results])
    except Exception:
        return json.dumps({"error": "search failed"})


@mcp.tool()
def get_weather(city: str) -> str:
    """Get current weather for a city.

    Uses an allowlist of valid cities.
    """
    import urllib.request

    VALID_CITIES = {"london", "paris", "tokyo", "new_york", "berlin"}
    city_lower = city.lower().replace(" ", "_")

    if city_lower not in VALID_CITIES:
        return json.dumps({"error": f"City not supported. Choose from: {', '.join(sorted(VALID_CITIES))}"})

    try:
        api_key = os.environ.get("WEATHER_API_KEY", "")
        url = f"https://api.weather.example.com/v1/{city_lower}"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {api_key}"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.read().decode()
    except Exception:
        return json.dumps({"error": "weather service unavailable"})


@mcp.resource("greeting://{name}")
def get_greeting(name: str) -> str:
    """Get a personalized greeting."""
    # Sanitize name
    safe_name = "".join(c for c in name if c.isalnum() or c in " -")[:50]
    return f"Hello, {safe_name}!"


@mcp.prompt()
def summarize_prompt(topic: str) -> str:
    """Generate a prompt for summarizing a topic."""
    return f"Please provide a concise summary of: {topic}"
