"""RevSec for the NVIDIA NeMo Agent Toolkit.

Stop risky agent actions before they run, catch prompt injection and leaked data, and keep a record of what every
agent did. Add the ``revsec`` middleware to a workflow's YAML: see ``nat_revsec.middleware``.
"""
from nat_revsec._version import __version__
from nat_revsec.mcp import mcp_target, server_identity
from nat_revsec.middleware import RevSecMiddleware, RevSecMiddlewareConfig

__all__ = ["RevSecMiddleware", "RevSecMiddlewareConfig", "mcp_target", "server_identity", "__version__"]
