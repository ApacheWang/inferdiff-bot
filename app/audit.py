"""Inspect pasted SSE locally. Only fixed findings leave the auditor."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from .privacy import redact_secrets


MAX_SNIPPET = 256 * 1024
SUCCESS = ("completed", "stop", "end_turn", "tool_calls", "tool_use", "STOP")
ESCAPED_REPLACEMENT = re.compile(r"(?<!\\)(?:\\\\)*\\u[fF]{3}[dD]")
USAGE_COUNTS = (
    "input_tokens", "output_tokens", "prompt_tokens", "completion_tokens", "total_tokens",
    "promptTokenCount", "candidatesTokenCount", "totalTokenCount", "thoughtsTokenCount",
)


@dataclass(frozen=True)
class AuditResult:
    findings: tuple[str, ...]
    redacted: bool = False
    malformed: bool = False

    @property
    def grade(self) -> str:
        return "F" if self.findings or self.malformed else "A+"


def _mapping(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _objects(value: object) -> Iterator[tuple[int, dict]]:
    if isinstance(value, list):
        for position, item in enumerate(value):
            if isinstance(item, dict):
                yield position, item


def _index(value: object, default: int) -> int:
    return value if type(value) is int and value >= 0 else default


def _non_json_constant(_: str) -> None:
    raise ValueError("Invalid JSON constant")


def _decode(payload: str) -> object:
    try:
        return json.loads(payload, parse_constant=_non_json_constant)
    except (ValueError, RecursionError):
        return None


def _decode_frame(lines: list[str]) -> Iterator[dict | None]:
    # SSE permits multiline data. A paste may also omit the blank lines between events.
    combined = _decode("\n".join(lines)) if len(lines) > 1 else None
    if isinstance(combined, dict):
        yield combined
    else:
        for line in lines:
            if line.strip() != "[DONE]":
                payload = _decode(line)
                yield payload if isinstance(payload, dict) else None


def _frames(snippet: str) -> Iterator[tuple[str, dict | None]]:
    event = ""
    lines = []
    snippet = snippet.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    for raw in snippet.split("\n"):
        line = raw.strip()
        if not line or line.startswith(("event:", "```", "~~~")):
            for payload in _decode_frame(lines):
                yield event, payload
            lines.clear()
            event = line[6:].strip() if line.startswith("event:") else ""
        elif line.startswith("data:"):
            lines.append(line[5:].lstrip())
    for payload in _decode_frame(lines):
        yield event, payload


def _has_replacement(value: object) -> bool:
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str) and "\ufffd" in item:
            return True
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return False


@dataclass(repr=False)
class _Tool:
    identity: str = ""
    name: str = ""
    pieces: list[str] = field(default_factory=list)
    snapshot: object = None
    terminal_snapshots: list[object] = field(default_factory=list)
    started: bool = False

    def arguments(self) -> list[object]:
        if self.pieces:
            return ["".join(self.pieces), *self.terminal_snapshots]
        return self.terminal_snapshots or [self.snapshot]


@dataclass(repr=False)
class _Stream:
    successful: bool = False
    collision: bool = False
    tools: dict[int, _Tool] = field(default_factory=dict)

    def tool(self, index: int, identity: object, name: object = None, *, start: bool = False) -> _Tool:
        tool = self.tools.setdefault(index, _Tool())
        if isinstance(identity, str) and identity:
            self.collision |= bool(tool.identity and tool.identity != identity)
            tool.identity = identity
        if isinstance(name, str) and name:
            self.collision |= bool(tool.name and tool.name != name)
            tool.name = name
        self.collision |= start and tool.started
        tool.started |= start
        return tool


def _chat(stream: _Stream, choice: dict) -> None:
    stream.successful |= choice.get("finish_reason") in SUCCESS
    delta = _mapping(choice.get("delta"))
    seen = set()
    for position, call in _objects(delta.get("tool_calls")):
        index = _index(call.get("index"), position)
        stream.collision |= index in seen
        seen.add(index)
        function = _mapping(call.get("function"))
        tool = stream.tool(index, call.get("id"), function.get("name"))
        arguments = function.get("arguments")
        if isinstance(arguments, str) and arguments:
            tool.pieces.append(arguments)
    if "function_call" in delta:  # Legacy Chat Completions function calling.
        function = _mapping(delta["function_call"])
        tool = stream.tool(0, None, function.get("name"))
        arguments = function.get("arguments")
        if isinstance(arguments, str) and arguments:
            tool.pieces.append(arguments)
        stream.successful |= choice.get("finish_reason") == "function_call"


def _responses(stream: _Stream, event: str, payload: dict, response: dict) -> None:
    stream.successful |= event == "response.completed" or response.get("status") == "completed"
    index = _index(payload.get("output_index"), 0)
    if event in ("response.output_item.added", "response.output_item.done"):
        item = _mapping(payload.get("item"))
        if item.get("type") == "function_call":
            start = event.endswith(".added")
            tool = stream.tool(index, item.get("id"), item.get("name"), start=start)
            if start:
                tool.snapshot = item.get("arguments")
            else:
                tool.terminal_snapshots.append(item.get("arguments"))
    elif event in ("response.function_call_arguments.delta", "response.function_call_arguments.done"):
        tool = stream.tool(index, payload.get("item_id"))
        if event.endswith(".done"):
            tool.terminal_snapshots.append(payload.get("arguments"))
        elif isinstance(payload.get("delta"), str):
            tool.pieces.append(payload["delta"])
    for position, item in _objects(response.get("output")):
        if item.get("type") == "function_call":
            tool = stream.tool(position, item.get("id"), item.get("name"))
            tool.terminal_snapshots.append(item.get("arguments"))


def _anthropic(stream: _Stream, event: str, payload: dict, message: dict) -> None:
    delta = _mapping(payload.get("delta"))
    stream.successful |= delta.get("stop_reason") in SUCCESS or message.get("stop_reason") in SUCCESS
    index = _index(payload.get("index"), 0)
    if event == "content_block_start":
        block = _mapping(payload.get("content_block"))
        if block.get("type") == "tool_use":
            tool = stream.tool(index, block.get("id"), block.get("name"), start=True)
            tool.snapshot = block.get("input")
    elif event == "content_block_delta" and delta.get("type") == "input_json_delta":
        tool = stream.tool(index, None)
        if isinstance(delta.get("partial_json"), str):
            tool.pieces.append(delta["partial_json"])


def _gemini(stream: _Stream, candidate: dict) -> None:
    stream.successful |= candidate.get("finishReason") in SUCCESS
    for _, part in _objects(_mapping(candidate.get("content")).get("parts")):
        call = _mapping(part.get("functionCall"))
        if call:
            # Parts have no persistent tool position across Gemini streaming frames.
            stream.tools[len(stream.tools)] = _Tool(snapshot=call.get("args", {}))


def _usage(*sections: object) -> bool:
    for section in sections:
        counts = _mapping(section)
        for key in USAGE_COUNTS:
            count = counts.get(key)
            if type(count) is int and count >= 0:
                return True
    return False


def audit_sse(snippet: str) -> AuditResult:
    if len(snippet) > MAX_SNIPPET:
        return AuditResult((), malformed=True)
    replacement = "\ufffd" in snippet or bool(ESCAPED_REPLACEMENT.search(snippet))
    safe = redact_secrets(snippet)
    redacted = safe != snippet
    del snippet
    streams: dict[tuple[str, int], _Stream] = {}
    saw_frame = saw_usage = malformed = False

    for name, payload in _frames(safe):
        if payload is None:
            malformed = True
            continue
        saw_frame = True
        replacement |= _has_replacement(payload)
        # Parsing decodes JSON escapes that can hide a credential from the wire scrubber.
        try:
            decoded = json.dumps(payload, ensure_ascii=False)
        except RecursionError:
            malformed = True
            continue
        cleaned = redact_secrets(decoded)
        if cleaned != decoded:
            redacted = True
            scrubbed_payload = _decode(cleaned)
            if not isinstance(scrubbed_payload, dict):
                malformed = True
                continue
            payload = scrubbed_payload
        event = payload.get("type", name)
        response = _mapping(payload.get("response"))
        message = _mapping(payload.get("message"))
        saw_usage |= _usage(payload.get("usage"), payload.get("usageMetadata"),
                            response.get("usage"), message.get("usage"))
        if isinstance(event, str) and event.startswith("response."):
            _responses(streams.setdefault(("responses", 0), _Stream()), event, payload, response)
        elif isinstance(event, str) and event.startswith(("message_", "content_block_")):
            _anthropic(streams.setdefault(("anthropic", 0), _Stream()), event, payload, message)
        for position, choice in _objects(payload.get("choices")):
            scope = "chat", _index(choice.get("index"), position)
            _chat(streams.setdefault(scope, _Stream()), choice)
        for position, candidate in _objects(payload.get("candidates")):
            scope = "gemini", _index(candidate.get("index"), position)
            _gemini(streams.setdefault(scope, _Stream()), candidate)

    truncated = False
    for stream in streams.values():
        for tool in stream.tools.values():
            for arguments in tool.arguments():
                if isinstance(arguments, str):
                    replacement |= bool(ESCAPED_REPLACEMENT.search(arguments))
                    scrubbed = redact_secrets(arguments)
                    redacted |= scrubbed != arguments
                    arguments = _decode(scrubbed)
                replacement |= _has_replacement(arguments)
                truncated |= stream.successful and not isinstance(arguments, dict)

    breached = (truncated, replacement, any(stream.collision for stream in streams.values()), not saw_usage)
    findings = tuple(f"D{index}" for index, failed in enumerate(breached, 1) if failed)
    return AuditResult(findings, redacted=redacted, malformed=malformed or not saw_frame)
