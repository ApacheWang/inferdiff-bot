"""Command dispatch and localized bot replies."""

from __future__ import annotations

import json
import re
import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import unquote

from .audit import audit_sse
from .checker import (
    GRADES, PROBE_IDS, PROTOCOL_PROBES, CheckResult, ProtocolUnavailable, RelayChecker, RelayTarget, UnsafeTarget,
)
from .crypto import verify_pro_code
from .privacy import contains_secrets
from .storage import MONITOR_QUOTA, NoLicense, QuotaExceeded, Store, WatchSummary


DEFAULT_INTERVAL_MIN = 15
CHECK_USAGE = "/check <base_url> <model> [api_key] [--protocol openai|anthropic|gemini]"
COMPARE_USAGE = "/compare <urlA> <modelA> [keyA] | <urlB> <modelB> [keyB]"

HELP = {
    "en": (
        "inferdiff relay checks\n"
        f"{CHECK_USAGE} · Anthropic and Gemini require inferdiff >= 0.2\n"
        "/audit <raw_sse> · Audit pasted SSE offline in DMs or groups\n"
        f"{COMPARE_USAGE} · Compare two relays. Omit keys in groups.\n"
        "/activate <pro_code> or /redeem <pro_code> · Enable Watchdog\n"
        "/watch <label> <base_url> <model> <api_key> [interval_min]\n"
        "/monitors · List monitors\n/unwatch <id> · Remove a monitor\n"
        "/status · Pro plan and monitor health in this DM\n"
        "/export · Copy the Watchdog summary as JSON\n/lang zh|en\n\n"
        "Send keys only in a DM. /check and /compare keys are never saved. "
        "Watchdog keys are encrypted at rest. Each chat manages its own monitors."
    ),
    "zh": (
        "inferdiff 中转检测\n"
        f"{CHECK_USAGE} · Anthropic 和 Gemini 需要 inferdiff >= 0.2\n"
        "/audit <raw_sse> · 在私聊或群聊中离线审计 SSE 片段\n"
        f"{COMPARE_USAGE} · 对比两个中转，群聊请省略密钥\n"
        "/activate <pro_code> 或 /redeem <pro_code> · 激活定时监控\n"
        "/watch <label> <base_url> <model> <api_key> [interval_min] · 添加监控\n"
        "/monitors · 查看监控\n/unwatch <id> · 删除监控\n"
        "/status · 查看当前私聊的 Pro 套餐和监控状态\n"
        "/export · 导出可复制的 JSON 监控摘要\n/lang zh|en · 切换语言\n\n"
        "请仅在私聊中发送密钥。/check 和 /compare 不保存密钥，定时监控的密钥加密存储。每个会话独立管理监控。"
    ),
}


def localized(lang: str, en: str, zh: str) -> str:
    return zh if lang == "zh" else en


@dataclass
class Incoming:
    owner: str
    text: str = field(repr=False)
    is_private: bool = True
    delete: Callable[[], None] | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Comparison:
    left: CheckResult
    right: CheckResult
    lang: str

    @staticmethod
    def _rank(result: CheckResult) -> tuple[int, int, int, int]:
        return (GRADES.index(result.grade), result.probes.count("PASS"),
                -result.p0_count, -len(result.p1_probes))

    def verdict(self) -> str:
        left, right = self._rank(self.left), self._rank(self.right)
        winner = "A" if left > right else "B" if right > left else "Tie"
        winner_zh = "平局" if winner == "Tie" else winner
        return localized(self.lang, f"Winner: {winner}", f"胜出：{winner_zh}")

    def columns(self) -> tuple[list[str], list[str]]:
        return self._column("A", self.left), self._column("B", self.right)

    def _column(self, side: str, result: CheckResult) -> list[str]:
        count = f"{result.probes.count('PASS')}/{len(PROBE_IDS)}"
        ttft = f"{result.ttft_ms:.1f} ms" if result.ttft_ms is not None else "—"
        p0 = ", ".join(pid for pid, status in zip(PROBE_IDS, result.probes) if status == "FAIL")
        return [
            localized(self.lang, f"Relay {side}", f"中转 {side}"),
            localized(self.lang, f"Grade {result.grade}", f"评级 {result.grade}"),
            localized(self.lang, f"Passed {count}", f"通过 {count}"),
            localized(self.lang, f"Effective TTFT {ttft}", f"有效 TTFT {ttft}"),
            f"P0 {p0 or '—'}",
            f"P1 {', '.join(result.p1_probes) or '—'}",
        ]

    def cta(self) -> str:
        return localized(self.lang, "Monitor both 24/7 with `/watch` + `/redeem IDPRO-...` in a DM.",
                         "在私聊中使用 `/watch` 和 `/redeem IDPRO-...` 全天候监控两个中转。")


@dataclass(frozen=True)
class Report:
    title: str
    body: str
    code: bool = False


Reply = str | Comparison | Report


def _check_options(args: list[str]) -> tuple[list[str], str | None]:
    fields = []
    protocols = []
    remaining = iter(args)
    for arg in remaining:
        if arg == "--protocol":
            protocols.append(next(remaining, ""))
        elif arg.startswith("--protocol="):
            protocols.append(arg.partition("=")[2])
        else:
            fields.append(arg)
    if not protocols:
        return fields, "openai"
    if len(protocols) == 1 and protocols[0] in PROTOCOL_PROBES:
        return fields, protocols[0]
    return fields, None


def _compare_sides(args: list[str]) -> tuple[list[str], list[str]] | None:
    if args.count("|") != 1:
        return None
    split = args.index("|")
    return args[:split], args[split + 1:]


def _contains_secret(command: str, args: list[str], text: str) -> bool:
    if command in {"watch", "activate", "redeem"} or (command == "check" and len(args) >= 3):
        return True
    if contains_secrets(text) or any(contains_secrets(arg) for arg in args):
        return True
    if command == "compare":
        sides = _compare_sides(args)
        if sides is None:
            return len(args) > 4
        return any(len(side) > 2 or (side and any(char in side[0] for char in "@?#")) for side in sides)
    return command == "check" and bool(args) and any(char in args[0] for char in "@?#")


def _discard_source(message: Incoming) -> None:
    if message.delete is not None:
        try:
            message.delete()
        except Exception:
            # Telegram may lack permission to delete a group message.
            pass


def _valid_metadata(value: str, max_length: int) -> bool:
    return bool(value.strip()) and len(value) <= max_length and value.isprintable()


def _valid_key(value: str | None) -> bool:
    return value is None or (0 < len(value) <= 4096 and value.isascii()
                             and all(32 < ord(char) < 127 for char in value))


def _repeats_key(key: str | None, *values: str) -> bool:
    return key is not None and any(key in value or key in unquote(value) for value in values)


def _utc_text(timestamp: float, *, seconds: bool = False) -> str:
    try:
        pattern = "%Y-%m-%d %H:%M:%S UTC" if seconds else "%Y-%m-%d %H:%M UTC"
        return datetime.fromtimestamp(timestamp, UTC).strftime(pattern)
    except (ValueError, OSError, OverflowError):
        return str(timestamp) + " UTC (Unix)"


def format_card(result: CheckResult, lang: str) -> str:
    status_names = {"PASS": "通过", "WARN": "警告", "FAIL": "失败", "SKIP": "跳过", "ERROR": "错误"}
    lines = [localized(lang, f"Grade {result.grade}", f"评级 {result.grade}")]
    for offset in range(0, len(result.probe_ids), 4):
        lines.append(" · ".join(
            f"{pid} {localized(lang, status, status_names[status])}"
            for pid, status in zip(result.probe_ids[offset:offset + 4], result.probes[offset:offset + 4])
        ))
    ttft = f"{result.ttft_ms:.1f} ms" if result.ttft_ms is not None else "—"
    lines.append(localized(lang, f"TTFT (median) {ttft}", f"TTFT（中位数）{ttft}"))
    if result.p0_count:
        failed = ", ".join(pid for pid, status in zip(result.probe_ids, result.probes) if status == "FAIL")
        lines.append(localized(lang, f"🚨 {result.p0_count} P0 breaches · {failed}",
                               f"🚨 {result.p0_count} 项 P0 协议故障 · {failed}"))
    else:
        lines.append(localized(lang, "0 P0 breaches", "0 项 P0 协议故障"))
    return "\n".join(lines)


def _audit(snippet: str, lang: str) -> Reply:
    if not snippet:
        return localized(lang, "Paste SSE lines after /audit.", "请在 /audit 后粘贴 SSE 数据。")
    result = audit_sse(snippet)
    descriptions = {
        "D1": ("Truncated tool JSON reported as complete", "工具 JSON 被截断，但流报告已完成"),
        "D2": ("Unicode replacement character (U+FFFD)", "出现 Unicode 替换字符（U+FFFD）"),
        "D3": ("Colliding tool indices", "工具索引冲突"),
        "D4": ("Missing usage", "缺少用量信息"),
    }
    lines = [f"{finding} · {localized(lang, *descriptions[finding])}" for finding in result.findings]
    if result.malformed:
        lines.append(localized(lang, "Malformed SSE data", "SSE 数据格式有误"))
    if not lines:
        lines.append(localized(lang, "No findings.", "未发现异常。"))
    if result.redacted:
        lines.append(localized(lang, "Credentials redacted.", "已遮盖凭据。"))
    title = localized(lang, f"SSE audit · Grade {result.grade}", f"SSE 审计 · 评级 {result.grade}")
    return Report(title, "\n".join(lines))


def _export(summary: WatchSummary, state: str, lang: str) -> Report:
    payload = {
        "plan": state,
        "pro_expiry_utc": _utc_text(summary.expiry) if summary.expiry is not None else None,
        "monitors": [
            {
                "id": monitor.id,
                "label": monitor.label,
                "grade": monitor.last_grade,
                "status": monitor.last_status,
                "consecutive_failures": monitor.consecutive_failures,
                "uptime_pct": round(monitor.uptime_pct, 1) if monitor.uptime_pct is not None else None,
                "last_checked_utc": (
                    _utc_text(monitor.last_checked_at, seconds=True) if monitor.last_checked_at is not None else None
                ),
            }
            for monitor in summary.monitors
        ],
    }
    # Break embedded Markdown fences while keeping the export valid JSON.
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("```", r"``\u0060")
    return Report(localized(lang, "Watchdog export", "定时监控导出"), body, code=True)


class Router:
    def __init__(self, store: Store, check: RelayChecker, secret: bytes,
                 clock: Callable[[], float] = time.time):
        self.store = store
        self.check = check
        self.secret = secret
        self.clock = clock

    def dispatch(self, message: Incoming) -> Reply:
        text, message.text = message.text.strip(), ""
        if not text.startswith("/"):
            return ""
        command_token = text.split(maxsplit=1)[0]
        command = command_token[1:].partition("@")[0].lower()
        if command == "audit":
            return _audit(text[len(command_token):].lstrip(), self.store.get_lang(message.owner))
        try:
            args = shlex.split(text)[1:]
        except ValueError:
            args = None
        protocol = None
        if command == "check" and args is not None:
            args, protocol = _check_options(args)
        secret_input = _contains_secret(command, text.split()[1:] if args is None else args, text)
        if secret_input:
            _discard_source(message)
        lang = self.store.get_lang(message.owner)
        direct = localized(lang, "Send API keys and Watchdog commands in a DM.",
                           "请在私聊中发送 API 密钥和监控命令。")
        if not message.is_private and secret_input:
            return direct
        if args is None:
            return localized(lang, "Invalid command syntax. See /help.", "命令格式有误，请查看 /help。")
        if command in {"start", "help"}:
            return HELP[lang]
        if command == "lang":
            if len(args) == 1 and args[0] in HELP:
                self.store.set_lang(message.owner, args[0])
                return localized(args[0], "Language set to English.", "已切换为中文。")
            return "/lang zh|en"
        if command == "check":
            return self._check(args, protocol, lang)
        if command == "compare":
            return self._compare(args, lang)
        if command in {"activate", "redeem"}:
            return self._activate(message.owner, args, lang)
        if command == "watch":
            return self._watch(message.owner, args, lang)
        if command == "monitors":
            return self._monitors(message.owner, lang) if message.is_private else direct
        if command == "unwatch":
            return self._unwatch(message.owner, args, lang) if message.is_private else direct
        if command in {"status", "export"}:
            return self._status(message.owner, lang, export=command == "export") if message.is_private else direct
        return localized(lang, "Unknown command. See /help.", "未知命令，请查看 /help。")

    def _check(self, args: list[str], protocol: str | None, lang: str) -> str:
        if len(args) not in (2, 3) or protocol is None:
            return CHECK_USAGE
        url, model, *keys = args
        key = keys[0] if keys else None
        if not _valid_metadata(model, 128) or not _valid_key(key) or _repeats_key(key, url, model):
            return self._invalid_fields(lang)
        if contains_secrets(url):
            return self._unsafe(lang)
        if contains_secrets(model):
            return self._invalid_fields(lang)
        try:
            if protocol == "openai":
                result = self.check(url, model, key)
            else:
                result = self.check(url, model, key, protocol=protocol)
            return format_card(result, lang)
        except ProtocolUnavailable:
            return "This protocol requires inferdiff >= 0.2.\n此协议需要 inferdiff >= 0.2。"
        except UnsafeTarget:
            return self._unsafe(lang)

    def _compare(self, args: list[str], lang: str) -> Reply:
        sides = _compare_sides(args)
        if sides is None or any(len(side) not in (2, 3) for side in sides):
            return COMPARE_USAGE
        relays: list[RelayTarget] = []
        metadata = [value for side in sides for value in side[:2]]
        for url, model, *keys in sides:
            key = keys[0] if keys else None
            if not _valid_metadata(model, 128) or not _valid_key(key) or _repeats_key(key, *metadata):
                return self._invalid_fields(lang)
            relays.append((url, model, key))
        if any(contains_secrets(value) for value in metadata):
            return self._invalid_fields(lang)
        try:
            left, right = self.check.compare(*relays)
        except UnsafeTarget:
            return self._unsafe(lang)
        return Comparison(left, right, lang)

    def _activate(self, owner: str, args: list[str], lang: str) -> str:
        if len(args) != 1:
            return "/activate <pro_code>"
        try:
            expiry = verify_pro_code(args[0], self.secret, now=int(self.clock()))
        except ValueError:
            return localized(lang, "Invalid or expired Pro code.", "Pro 激活码无效或已过期。")
        expiry = _utc_text(self.store.activate(owner, expiry))
        return localized(lang, f"Pro active until {expiry}.", f"Pro 已激活，有效期至 {expiry}。")

    def _watch(self, owner: str, args: list[str], lang: str) -> str:
        usage = "/watch <label> <base_url> <model> <api_key> [interval_min]"
        if len(args) not in (4, 5):
            return usage
        now = self.clock()
        no_license = localized(lang, "Pro required. Use /activate <pro_code>.",
                               "此功能需要 Pro。请使用 /activate <pro_code>。")
        if (self.store.license_expiry(owner) or 0) <= now:
            return no_license
        label, url, model, key = args[:4]
        if not _valid_metadata(label, 80) or not _valid_metadata(model, 128) or not _valid_key(key):
            return self._invalid_fields(lang)
        if _repeats_key(key, label, url, model) or any(contains_secrets(value) for value in (label, url, model)):
            return self._invalid_fields(lang)
        interval = DEFAULT_INTERVAL_MIN
        if len(args) == 5:
            if not re.fullmatch(r"[0-9]{1,4}", args[4]) or not 1 <= int(args[4]) <= 1440:
                return localized(lang, "Interval must be 1–1440 minutes.", "间隔须为 1–1440 分钟。")
            interval = int(args[4])
        try:
            self.check.validate(url)
            monitor = self.store.add_monitor(owner, label, url, model, key, interval, now)
        except UnsafeTarget:
            return self._unsafe(lang)
        except NoLicense:
            return no_license
        except QuotaExceeded:
            return localized(lang, f"Monitor limit reached ({MONITOR_QUOTA} per chat).",
                             f"监控数量已达上限（每会话 {MONITOR_QUOTA} 个）。")
        except ValueError:
            return self._invalid_fields(lang)
        try:
            result = self.check(url, model, key)
        except UnsafeTarget:
            self.store.remove_monitor(owner, monitor.id)
            return self._unsafe(lang)
        self.store.record_run(monitor, result, self.clock(), 0, initial=True)
        added = localized(lang, f"Monitor #{monitor.id} added · every {interval} min",
                          f"已添加监控 #{monitor.id} · 每 {interval} 分钟")
        return f"{added}\n{format_card(result, lang)}"

    def _monitors(self, owner: str, lang: str) -> str:
        monitors = self.store.watch_summary(owner).monitors
        if not monitors:
            return localized(lang, "No monitors in this chat.", "此会话暂无监控。")
        unit = localized(lang, " min", " 分钟")
        return "\n".join(
            f"#{monitor.id} {monitor.label} · {monitor.interval_min}{unit} · {monitor.last_grade or '—'}"
            for monitor in monitors
        )

    def _unwatch(self, owner: str, args: list[str], lang: str) -> str:
        if len(args) != 1 or not re.fullmatch(r"[0-9]{1,19}", args[0]) or int(args[0]) >= 2**63:
            return "/unwatch <id>"
        if self.store.remove_monitor(owner, int(args[0])):
            return localized(lang, "Monitor removed.", "已删除监控。")
        return localized(lang, "Monitor not found in this chat.", "此会话中未找到该监控。")

    def _status(self, owner: str, lang: str, *, export: bool) -> Report:
        summary = self.store.watch_summary(owner)
        expiry = summary.expiry
        if expiry is not None and expiry > self.clock():
            state = "active"
            plan = localized(lang, f"Pro active until {_utc_text(expiry)}", f"Pro 有效期至 {_utc_text(expiry)}")
        elif expiry is not None:
            state = "paused"
            plan = localized(lang, f"Pro expired {_utc_text(expiry)} · Watchdog paused",
                             f"Pro 已于 {_utc_text(expiry)} 到期 · 定时监控已暂停")
        else:
            state = "free"
            plan = localized(lang, "Free plan · Watchdog requires Pro", "免费套餐 · 定时监控需要 Pro")
        if export:
            return _export(summary, state, lang)
        count = f"{len(summary.monitors)}/{MONITOR_QUOTA}"
        sections = [plan + "\n" + localized(lang, f"Monitors {count}", f"监控 {count}")]
        statuses = {"PASS": "通过", "FAIL": "失败", "—": "—"}
        for monitor in summary.monitors:
            grade = monitor.last_grade or "—"
            status = monitor.last_status or "—"
            failures = monitor.consecutive_failures
            uptime = f"{monitor.uptime_pct:.1f}%" if monitor.uptime_pct is not None else "—"
            checked = _utc_text(monitor.last_checked_at, seconds=True) if monitor.last_checked_at is not None else "—"
            sections.append(f"#{monitor.id} {monitor.label}\n" + localized(
                lang,
                f"Grade {grade} · {status} · Uptime {uptime}\n"
                f"Consecutive failures {failures} · Last checked {checked}",
                f"评级 {grade} · {statuses[status]} · 可用率 {uptime}\n"
                f"连续失败 {failures} 次 · 上次检查 {checked}",
            ))
        title = localized(lang, "Watchdog status", "定时监控状态")
        return Report(title, "\n\n".join(sections))

    @staticmethod
    def _invalid_fields(lang: str) -> str:
        return localized(lang, "Invalid label, model, or API key. Put the key only in the API-key field.",
                         "标签、模型或 API 密钥格式有误。请仅在密钥参数中填写密钥。")

    @staticmethod
    def _unsafe(lang: str) -> str:
        return localized(lang, "Blocked relay URL. Use a public HTTP(S) URL without embedded credentials, query, or fragment.",
                         "中转地址已被拦截。请使用不含内嵌凭据、查询参数或片段的公网 HTTP(S) 地址。")
