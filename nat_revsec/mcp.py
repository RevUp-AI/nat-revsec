"""MCP servers that RevSec recognises, for the NeMo Agent Toolkit.

The toolkit connects to an MCP server through an ``mcp_client`` function group
and names each of its tools ``<group>__<tool>``. RevSec files the server under
the group's name, with its address (remote) or the package its command starts
(local), so each call is checked against that server: its approval, its
policies and its known vulnerabilities. The launch's other arguments and the
values in its environment and headers, which can carry tokens, are never sent.

RevSec is also told how the workflow signs in to the server, by name only:
the header its key travels in (``custom_headers``), that an ``auth_provider``
signs in with OAuth, or the key variables a local server is started with
(``revsec.identity.mcp_sign_in``). It goes with the server's tools, so the
agent's page lists the sign-in among its identities.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlsplit

from revsec._launch import package_from_launch

try:  # revsec-sdk 0.5.5 and later
    from revsec.identity import mcp_sign_in as _mcp_sign_in
except ImportError:  # an older SDK: calls are checked as before, the sign-in is not read
    _mcp_sign_in = None

UNNAMED = "unnamed-mcp-server"
SEPARATORS = ("__", ".")          # the toolkit's group separator, then its legacy one
LIST_TIMEOUT_SECONDS = 5.0
MAX_PAGES = 20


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


def server_sign_in(server: Any, auth: Any = None) -> Optional[Dict[str, Any]]:
    """How the workflow signs in to the server of an ``mcp_client`` group, by name only: ``{"method", "names"}``
    from the names of the custom headers that carry a key, the kind of sign-in provider it uses (``auth``), or the
    key variables a local server is started with. None when nothing there reads as a sign-in. Never a value."""
    if _mcp_sign_in is None or server is None:
        return None
    return _mcp_sign_in(headers=getattr(server, "custom_headers", None), auth=auth, env=getattr(server, "env", None))


def mcp_groups(tool_names: Iterable[Any], builder: Any) -> Dict[str, Dict[str, Any]]:
    """The ``mcp_client`` groups behind a workflow's tool names (a whole group, or one of its tools), by group name:
    how RevSec recognises each group's server, and the server's settings (``config``)."""
    types = _mcp_config_types()
    found: Dict[str, Dict[str, Any]] = {}
    if not types or builder is None:
        return found
    for raw in tool_names or ():
        name = str(raw)
        for group in [name] + [name.split(sep, 1)[0] for sep in SEPARATORS if sep in name]:
            if group in found:
                break
            try:
                cfg = builder.get_function_group_config(group)
            except Exception:  # noqa: BLE001 — no group by that name
                continue
            if not isinstance(cfg, types):
                continue
            server = getattr(cfg, "server", None)
            found[group] = {**server_identity(group, url=str(server.url) if getattr(server, "url", None) else None,
                                              command=getattr(server, "command", None),
                                              args=getattr(server, "args", None)), "config": server}
            break
    return found


async def listed_tools(group: Any) -> Optional[List[Any]]:
    """The server's own answer to tools/list (each tool's name, description and parameters), read over the group's
    open connection. The toolkit keeps its own form of each tool's parameters, and RevSec compares tools with what
    was approved, so it is sent the server's. None when the group has no open connection."""
    session = getattr(getattr(group, "mcp_client", None), "_session", None)
    if session is None:
        return None
    import anyio
    with anyio.fail_after(LIST_TIMEOUT_SECONDS):
        response = await session.list_tools()
        tools = list(response.tools)
        for _ in range(MAX_PAGES):
            cursor = getattr(response, "nextCursor", None)
            if not cursor:
                break
            from mcp.types import PaginatedRequestParams
            response = await session.list_tools(params=PaginatedRequestParams(cursor=cursor))
            tools.extend(response.tools)
    return tools
