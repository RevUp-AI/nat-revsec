"""Registers the ``revsec`` middleware with the NeMo Agent Toolkit (found through the ``nat.components`` entry point,
so installing the package is enough)."""
from __future__ import annotations

from typing import Any, AsyncGenerator

from nat.cli.register_workflow import register_middleware

from nat_revsec.middleware import RevSecMiddleware, RevSecMiddlewareConfig


@register_middleware(config_type=RevSecMiddlewareConfig)
async def revsec_middleware(config: RevSecMiddlewareConfig, builder: Any) -> AsyncGenerator[RevSecMiddleware, None]:
    """Build the RevSec middleware from its configuration."""
    yield RevSecMiddleware(config, builder)
