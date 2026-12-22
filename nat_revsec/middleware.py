"""RevSec function middleware for the NVIDIA NeMo Agent Toolkit.

Add one ``revsec`` entry under ``middleware:`` and list it on the workflow, the
functions and the function groups it should cover::

    middleware:
      revsec:
        _type: revsec
        agent_name: orders-agent

    functions:
      lookup_order:
        _type: lookup_order
        middleware: [revsec]

    function_groups:
      github:
        _type: mcp_client
        server: {transport: streamable-http, url: "https://api.githubcopilot.com/mcp/"}
        middleware: [revsec]

    workflow:
      _type: react_agent
      tool_names: [lookup_order, github]
      llm_name: nim_llm
      middleware: [revsec]

What it does then, with nothing else to change in the workflow:

  * each tool call is checked by RevSec before it runs. A call to an MCP
    server's tool is checked against that MCP server; a call to one of the
    workflow's own functions is checked as the agent's, against its hold and
    its tool-call policies. A blocked call never runs; the agent gets a tool
    result saying why;
  * the request the workflow receives is checked before the agent sees it, and
    what each tool hands back is checked before the model reads it, with
    RevSec's Model Security check (instructions aimed at the model, secrets,
    personal data). A stopped request never reaches the model; a stopped tool
    result is replaced with one saying it was withheld;
  * the agent is put in RevSec's agent registry on its first request, with its
    model and tools;
  * RevSec is told which tools each MCP server offers (name, description and
    parameters, as the server lists them) and how the workflow signs in to the
    server, by name only: the header its key travels in, never the key. That
    lets RevSec notice a tool that changed after approval, and list the
    sign-in among the agent's identities.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from typing import Any, AsyncIterator, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field, SecretStr

from nat.data_models.middleware import FunctionMiddlewareBaseConfig
from nat.middleware.function_middleware import FunctionMiddleware
from nat.middleware.middleware import CallNext, CallNextStream, FunctionMiddlewareContext
from revsec import agent as _agent
from revsec import checks as _checks
from revsec import mcp as _mcp
from revsec import tools as _tools

from nat_revsec._version import __version__
from nat_revsec.mcp import listed_tools, mcp_groups, mcp_target, server_sign_in

try:  # revsec-sdk 0.5.5 and later
    from revsec import toolset as _toolset
except ImportError:  # an older SDK: calls are checked as before, the tool list is not sent
    _toolset = None

logger = logging.getLogger("nat_revsec")

INTEGRATION = f"nat-revsec/{__version__}"
FRAMEWORK = "nemo_agent_toolkit"          # RevSec's name for the NeMo Agent Toolkit in its framework registry
WORKFLOW = "<workflow>"                    # the toolkit's name for the workflow's own entry function
DEFAULT_AGENT_NAME = "nemo-agent-toolkit-workflow"
# A toolkit conversation becomes one RevSec session (a UUID), so its calls show as one chain in the Activity Explorer.
_SESSION_NAMESPACE = uuid.UUID("3d8e5a10-6b2c-4f7e-9a41-0c5b7e2f9d63")
# An MCP server's tool list is read for RevSec at most this often, whether or not the server answered, so a server
# that is slow to list its tools never adds a wait to every request.
RELIST_SECONDS = 300.0


class RevSecMiddlewareConfig(FunctionMiddlewareBaseConfig, name="revsec"):
    """RevSec checks for the workflow, functions and function groups that list this middleware."""

    agent_name: Optional[str] = Field(
        default=None, description="The agent's name in RevSec (one per agent; registering again updates the same "
        "agent). Default: the workflow's name, else 'nemo-agent-toolkit-workflow'.")
    api_key: Optional[SecretStr] = Field(
        default=None, description="A RevSec SDK key. Default: the REVSEC_API_KEY environment variable.")
    base_url: Optional[str] = Field(
        default=None, description="Your RevSec address ending in /fcc. Default: REVSEC_BASE_URL.")
    register_agent: bool = Field(default=True,
                                 description="Put the agent in RevSec's registry on its first request.")
    description: Optional[str] = Field(default=None, description="Shown on the agent in RevSec.")
    owner_email: Optional[str] = Field(default=None, description="Shown on the agent in RevSec.")
    environment: Optional[str] = Field(default=None, description="Shown on the agent in RevSec, e.g. production.")
    customer_facing: Optional[bool] = Field(
        default=None, description="Shown on the agent in RevSec; also feeds its setup rating.")
    on_block: Literal["message", "raise"] = Field(
        default="message", description="'message' hands the agent (or, for a stopped request, the caller) a result "
        "saying why; 'raise' raises revsec.RevsecBlocked instead. A tool result RevSec stops is always withheld.")
    failure_mode: Optional[Literal["fail_open", "fail_closed"]] = Field(
        default=None, description="When RevSec can't be reached: 'fail_open' (the SDK's default) lets calls go ahead, "
        "'fail_closed' blocks them.")
    check_prompts: Optional[bool] = Field(
        default=None, description="Check the workflow's request with Model Security (on by default). Turn it off when "
        "the workflow's model calls go through the RevSec AI gateway, which checks prompts already.")
    check_tool_results: Optional[bool] = Field(
        default=None, description="Check what tools hand back before the model reads it (on by default).")
    dlp: Optional[bool] = Field(
        default=None, description="Also scan what each call sends out for sensitive data (off by default).")
    enabled: bool = Field(default=True, description="Whether the middleware runs.")


def _text_of(content: Any) -> str:
    """A message's content as text: a string, or the text parts of a list of parts."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        texts = []
        for part in content:
            text = part.get("text") if isinstance(part, dict) else getattr(part, "text", None)
            if isinstance(text, str) and text.strip():
                texts.append(text)
        return "\n".join(texts)
    return "" if content is None else str(content)


def _request_text(args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> str:
    """What the workflow was asked: a plain string, a chat request's input message, or its last user message."""
    value = args[0] if args else next(iter(kwargs.values()), None)
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    message = getattr(value, "input_message", None)
    if isinstance(message, str) and message.strip():
        return message
    messages = getattr(value, "messages", None)
    if isinstance(messages, list) and messages:
        for m in reversed(messages):
            role = getattr(m, "role", None)
            role = getattr(role, "value", role)
            if str(role).lower() == "user":
                return _text_of(getattr(m, "content", None))
        return _text_of(getattr(messages[-1], "content", None))
    if isinstance(value, BaseModel):
        return json.dumps(value.model_dump(mode="json"), ensure_ascii=False, default=str)
    return str(value)


def _call_args(args: Tuple[Any, ...], kwargs: Dict[str, Any], context: FunctionMiddlewareContext) -> Dict[str, Any]:
    """A function call's arguments by name: a single input model or dict as its fields, positional values under the
    input schema's field names."""
    out: Dict[str, Any] = {}
    if len(args) == 1 and isinstance(args[0], BaseModel):
        out.update(args[0].model_dump(mode="json"))
    elif len(args) == 1 and isinstance(args[0], dict):
        out.update(args[0])
    elif args:
        fields = list(getattr(context.input_schema, "model_fields", None) or {})
        for i, value in enumerate(args):
            out[fields[i] if i < len(fields) else f"arg{i}"] = value
    out.update(kwargs)
    return json.loads(json.dumps(out, default=str))


class RevSecMiddleware(FunctionMiddleware):
    """Checks the workflow's request, each tool call and each tool result with RevSec, and registers the agent."""

    def __init__(self, config: RevSecMiddlewareConfig, builder: Any = None) -> None:
        super().__init__()
        if config.agent_name is not None and not config.agent_name.strip():
            raise ValueError("agent_name, when given, is the agent's name in RevSec and can't be blank")
        key = config.api_key.get_secret_value() if config.api_key else None
        key = key or _mcp._config.api_key or os.environ.get("REVSEC_API_KEY")
        if not key:
            raise ValueError("RevSec key not set: set api_key in the revsec middleware or REVSEC_API_KEY "
                             "(Customer accounts → New key, or Settings → SDK, in the RevSec console issues one)")
        _mcp.configure(api_key=key, base_url=config.base_url, failure_mode=config.failure_mode,
                       check_prompts=config.check_prompts, check_tool_results=config.check_tool_results,
                       dlp=config.dlp)
        self._cfg = config
        self._builder = builder
        self.agent_name = config.agent_name.strip() if config.agent_name else None
        self.agent_id: Optional[str] = None
        self.agent_status: Optional[str] = None
        self._registered = not config.register_agent
        self._register_lock = asyncio.Lock()
        self._model: Optional[str] = None
        self._tools_read: Dict[str, float] = {}            # MCP group → when its tool list was last read for RevSec

    @property
    def enabled(self) -> bool:
        return self._cfg.enabled

    # ── registration ──────────────────────────────────────────────────────

    def _model_of(self, llm_name: Any) -> Optional[str]:
        if not llm_name or self._builder is None:
            return None
        try:
            llm = self._builder.get_llm_config(llm_name)
        except Exception:  # noqa: BLE001 — no such LLM in this builder: no model to report
            return None
        for attr in ("model_name", "model", "model_id", "deployment_name"):
            value = getattr(llm, attr, None)
            if isinstance(value, str) and value:
                return value
        return None

    async def aregister_agent(self, workflow_config: Any = None) -> Optional[str]:
        """Put the agent in RevSec's registry now (the middleware otherwise does it on the first request). Returns its
        id, or None when RevSec refused or could not be reached: that is logged as an error and its calls are still
        checked, without the agent."""
        async with self._register_lock:
            if self._registered and workflow_config is None:
                return self.agent_id
            self._registered = True
            tools: List[str] = []
            if workflow_config is not None:
                self._model = self._model_of(getattr(workflow_config, "llm_name", None)) or self._model
                tools = [str(t) for t in (getattr(workflow_config, "tool_names", None) or [])]
            name = self.agent_name or getattr(workflow_config, "name", None) or DEFAULT_AGENT_NAME
            try:
                me = await _agent.aregister(
                    name=name, framework=FRAMEWORK, models=[self._model] if self._model else [], tools=tools,
                    tags={"integration": INTEGRATION}, customer_facing=self._cfg.customer_facing,
                    **{k: v for k, v in (("description", self._cfg.description), ("owner_email", self._cfg.owner_email),
                                         ("environment", self._cfg.environment)) if v})
            except _agent.RegistrationFailed as e:
                logger.error("RevSec did not register agent %r: %s. Its calls are still checked, but agent-level "
                             "rules can't apply to it.", name, e)
                return None
            self.agent_name = name
            self.agent_id, self.agent_status = me.agent_id, me.status
            return self.agent_id

    @staticmethod
    def _session() -> Optional[str]:
        try:
            from nat.builder.context import Context
            ctx = Context.get()
            sid = ctx.conversation_id or ctx.workflow_run_id
        except Exception:  # noqa: BLE001 — outside a workflow run: no session
            sid = None
        return str(uuid.uuid5(_SESSION_NAMESPACE, str(sid))) if sid else None

    async def _report_mcp_tools(self, workflow_config: Any) -> None:
        """Tell RevSec what each MCP server's tools are, as the server lists them, and how the workflow signs in to
        the server (by name only). Each server's list is read at most every few minutes and sent once, then again
        only when it changes (``revsec.toolset``). Never raises, never stops a request."""
        if _toolset is None or not (_mcp._config.enabled and getattr(_mcp._config, "report_mcp_tools", False)):
            return
        try:
            groups = mcp_groups(getattr(workflow_config, "tool_names", None) or [], self._builder)
        except Exception as e:  # noqa: BLE001
            logger.warning("RevSec was not told which tools the workflow's MCP servers offer: %s", e)
            return
        now = time.monotonic()
        for name, ident in groups.items():
            if now - self._tools_read.get(name, -RELIST_SECONDS) < RELIST_SECONDS:
                continue
            self._tools_read[name] = now
            try:
                group = await self._builder.get_function_group(name)
                tools = await listed_tools(group)
                if not tools:
                    continue
                provider = getattr(ident["config"], "auth_provider", None)
                auth = await self._builder.get_auth_provider(provider) if provider else None
                await _toolset.report(server=ident["server"], tools=tools, server_url=ident.get("server_url"),
                                      package=ident.get("package"), transport=ident.get("transport"),
                                      agent_id=self.agent_id, sign_in=server_sign_in(ident["config"], auth))
            except Exception as e:  # noqa: BLE001 — a group that can't be read now is tried again later
                logger.debug("RevSec was not told which tools MCP server %r offers: %s", name, e)

    # ── the request, before the agent sees it ─────────────────────────────

    async def _check_request(self, args: Tuple[Any, ...], kwargs: Dict[str, Any],
                             context: FunctionMiddlewareContext) -> Optional[str]:
        """None when the request may go on; else the reply that stands in for the run."""
        if not self._registered:
            await self.aregister_agent(context.config)
        await self._report_mcp_tools(context.config)
        if not (_mcp._config.enabled and _mcp._config.check_prompts):
            return None
        prompt = _request_text(args, kwargs)
        if not prompt.strip():
            return None
        verdict = await _checks.check_prompt(prompt, agent_id=self.agent_id, model=self._model,
                                             session_id=self._session())
        if verdict.allowed:
            return None
        if self._cfg.on_block == "raise":
            raise _mcp.RevsecBlocked(verdict.as_decision())
        why = (verdict.reason or verdict.rule_name or "a RevSec policy").rstrip(". ")
        return f"Blocked by RevSec: {why}. This request was not sent to the model."

    # ── tool calls ────────────────────────────────────────────────────────

    def _blocked(self, decision: Any) -> str:
        if self._cfg.on_block == "raise":
            raise _mcp.RevsecBlocked(decision)
        reason = decision.reason or f"policy '{decision.policy_name or 'unnamed'}'"
        return f"Blocked by RevSec: {reason}"

    async def _before_tool(self, args: Tuple[Any, ...], kwargs: Dict[str, Any], context: FunctionMiddlewareContext
                           ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """(the result that stands in for a blocked call, None) or (None, what the call needs after it runs)."""
        if not self._registered:
            await self.aregister_agent()
        name = context.name
        call_args = _call_args(args, kwargs, context)
        session = self._session()
        target = mcp_target(name, self._builder)
        if target is None:
            # One of the workflow's own functions: checked as the agent's, never as an MCP server's.
            decision = await _tools.evaluate(tool=name, args=call_args, agent_id=self.agent_id, session_id=session)
            if not decision.allowed and not decision.soft_launch_only:
                return self._blocked(decision), None
            data = await _tools.scan_args(tool=name, args=call_args, agent_id=self.agent_id)
            if data is not None:
                return self._blocked(data), None
            return None, {"tool": name, "session": session, "event_id": None, "started": time.perf_counter()}
        server, tool = target["server"], target["tool"]
        extra = {k: target[k] for k in ("server_url", "package", "transport") if target.get(k)}
        decision = await _mcp.evaluate(server=server, tool=tool, args=call_args, agent_id=self.agent_id,
                                       tool_input_redacted=_mcp._redact_payload(call_args), session_id=session,
                                       **extra)
        if not decision.allowed and not decision.soft_launch_only:
            await _mcp.record_outcome(event_id=decision.event_id, outcome="blocked", response_latency_ms=0)
            return self._blocked(decision), None
        try:            # what the tool sends out, with revsec.mcp.configure(dlp=True)
            await _mcp._egress_dlp_gate(kwargs=call_args, server=server, tool=tool, agent_id=self.agent_id,
                                        api_key=None, event_id=decision.event_id)
        except _mcp.RevsecBlocked as blocked:
            return self._blocked(blocked.decision), None
        return None, {"tool": name, "session": session, "event_id": decision.event_id, "started": time.perf_counter()}

    async def _record(self, pending: Dict[str, Any], outcome: str, result: Any = None) -> None:
        if pending.get("event_id") is None:
            return
        size = None
        if result is not None:
            size = len(json.dumps(result if isinstance(result, (str, dict, list)) else str(result),
                                  default=str).encode("utf-8"))
        await _mcp.record_outcome(event_id=pending["event_id"], outcome=outcome,
                                  response_latency_ms=int((time.perf_counter() - pending["started"]) * 1000),
                                  response_size_bytes=size)

    async def _after_tool(self, pending: Dict[str, Any], result: Any) -> Any:
        """The tool's result, or what stands in for it when RevSec stops it."""
        if not (_mcp._config.enabled and _mcp._config.check_tool_results):
            return result
        text = _checks.result_text(result)
        if not text.strip():
            return result
        verdict = await _checks.check_tool_result(text, tool=pending["tool"], agent_id=self.agent_id,
                                                  session_id=pending["session"])
        return result if verdict.allowed else verdict.withheld_text("tool result")

    # ── the toolkit's middleware hooks ────────────────────────────────────

    async def function_middleware_invoke(self, *args: Any, call_next: CallNext, context: FunctionMiddlewareContext,
                                         **kwargs: Any) -> Any:
        if context.name == WORKFLOW:
            stopped = await self._check_request(args, kwargs, context)
            if stopped is not None:
                return stopped
            return await call_next(*args, **kwargs)
        stopped, pending = await self._before_tool(args, kwargs, context)
        if stopped is not None:
            return stopped
        try:
            result = await call_next(*args, **kwargs)
        except Exception:
            await self._record(pending, "error")
            raise
        await self._record(pending, "success", result)
        return await self._after_tool(pending, result)

    async def function_middleware_stream(self, *args: Any, call_next: CallNextStream,
                                         context: FunctionMiddlewareContext, **kwargs: Any) -> AsyncIterator[Any]:
        if context.name == WORKFLOW:
            stopped = await self._check_request(args, kwargs, context)
            if stopped is not None:
                yield stopped
                return
            async for chunk in call_next(*args, **kwargs):
                yield chunk
            return
        stopped, pending = await self._before_tool(args, kwargs, context)
        if stopped is not None:
            yield stopped
            return
        try:
            async for chunk in call_next(*args, **kwargs):
                yield await self._after_tool(pending, chunk)
        except Exception:
            await self._record(pending, "error")
            raise
        await self._record(pending, "success")
