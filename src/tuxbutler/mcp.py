"""tuxbutler-mcp: stdio MCP server that turns tool calls into broker calls (spec §11.2).

Runs inside the agent sandbox as a child of Claude Code. It has no rights of its own:
everything goes over broker.sock, where the broker validates, asks for approval and logs.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from .client import Client
from .tools import action_for, tool_list

BROKER_SOCK = "/run/tuxbutler/broker.sock"
PROTOCOL = "2025-06-18"


def _text(result: dict) -> str:
    status = result.get("status")
    if status == "ok":
        return result.get("output") or "done"
    if status in ("denied", "expired"):
        return f"{status}: the owner did not approve this (request {result.get('request')})."
    return json.dumps({k: v for k, v in result.items() if k != "type"}, ensure_ascii=False)


class Server:
    def __init__(self, broker_sock: str = BROKER_SOCK):
        self.broker_sock = broker_sock

    def call_tool(self, name: str, args) -> dict:
        action = action_for(name)
        if action is None:
            return {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True}
        try:
            with Client(self.broker_sock) as c:
                res = c.request("call", action=action, args=args or {})
        except OSError as e:
            return {"content": [{"type": "text", "text": f"broker not reachable: {e}"}],
                    "isError": True}
        return {"content": [{"type": "text", "text": _text(res)}],
                "isError": res.get("status") != "ok"}

    def handle(self, msg: dict) -> dict | None:
        method, mid = msg.get("method"), msg.get("id")
        if mid is None:  # notification
            return None
        if method == "initialize":
            result = {"protocolVersion": msg.get("params", {}).get("protocolVersion", PROTOCOL),
                      "capabilities": {"tools": {}},
                      "serverInfo": {"name": "tuxbutler", "version": __version__}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": tool_list()}
        elif method == "tools/call":
            p = msg.get("params") or {}
            result = self.call_tool(p.get("name"), p.get("arguments"))
        else:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601, "message": f"method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def serve(self, inp=sys.stdin, out=sys.stdout) -> None:
        for line in inp:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                reply = {"jsonrpc": "2.0", "id": None,
                         "error": {"code": -32700, "message": "parse error"}}
            else:
                reply = self.handle(msg) if isinstance(msg, dict) else None
            if reply is not None:
                out.write(json.dumps(reply, ensure_ascii=False) + "\n")
                out.flush()


def main(argv=None) -> int:
    Server(*(argv or sys.argv[1:2])).serve()
    return 0
