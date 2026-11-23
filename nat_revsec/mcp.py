"""MCP servers that RevSec recognises, for the NeMo Agent Toolkit.

The toolkit connects to an MCP server through an ``mcp_client`` function group
and names each of its tools ``<group>__<tool>``. RevSec files the server under
the group's name, with its address (remote) or the package its command starts
(local), so each call is checked against that server: its approval, its
policies and its known vulnerabilities. The launch's other arguments and its
environment, which can carry tokens, are never sent.
"""
from __future__ import annotations

from typing import Any, Dict, Optional, Sequence
from urllib.parse import urlsplit

from revsec._launch import package_from_launch

UNNAMED = "unnamed-mcp-server"
SEPARATORS = ("__", ".")          # the toolkit's group separator, then its legacy one


def server_identity(name: Optional[str], *, url: Optional[str] = None, command: Optional[str] = None,
                    args: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """How RevSec recognises a server: its name, and its address when remote or the package a runner starts when
    local (never the launch's other arguments)."""
    ident: Dict[str, Any] = {}
    package = None
    if url:
        ident.update(server_url=str(url), transport="remote")
    elif command:
        ident["transport"] = "stdio"
        package = package_from_launch(str(command), [str(a) for a in (args or [])])
        if package:
            ident["package"] = package
    fallback = package or (urlsplit(str(url)).hostname if url else None)
    ident["server"] = name or fallback or UNNAMED
    return ident


def _mcp_config_types() -> tuple:
    """The toolkit's MCP client config types (an optional package: without it, nothing is an MCP tool)."""
    try:
        from nat.plugins.mcp.client.client_config import MCPClientBaseConfig
    except ImportError:
        return ()
    return (MCPClientBaseConfig,)


def mcp_target(function_name: str, builder: Any) -> Optional[Dict[str, Any]]:
    """For a function the toolkit got from an MCP server, the server's identity plus the tool's name on that server
    (``tool``); None for any other function."""
    types = _mcp_config_types()
    if not types or builder is None:
        return None
    for sep in SEPARATORS:
        if sep not in function_name:
            continue
        group, tool = function_name.split(sep, 1)
        try:
            cfg = builder.get_function_group_config(group)
        except Exception:  # noqa: BLE001 — no group by that name: not an MCP tool
            continue
        if not isinstance(cfg, types):
            continue
        server = getattr(cfg, "server", None)
        ident = server_identity(group, url=str(server.url) if getattr(server, "url", None) else None,
                                command=getattr(server, "command", None), args=getattr(server, "args", None))
        # A tool can be exposed under an alias (tool_overrides); RevSec checks it under its name on the server.
        for original, override in (getattr(cfg, "tool_overrides", None) or {}).items():
            if getattr(override, "alias", None) == tool:
                tool = original
                break
        ident["tool"] = tool
        return ident
    return None
