"""Telegram Bot API long polling and message delivery."""

from __future__ import annotations

import http.client
import json
import logging
import re
from collections import deque
from collections.abc import Callable
from functools import partial
from queue import Empty, SimpleQueue
from threading import BoundedSemaphore, Event, Lock, Thread
from unicodedata import east_asian_width
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .commands import Comparison, Incoming, Reply, Report


logger = logging.getLogger(__name__)
_MAX_RESPONSE = 4 * 1024 * 1024


class TelegramError(RuntimeError):
    """A Telegram API operation failed."""


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _markdown(comparison: Comparison) -> str:
    def width(text: str) -> int:
        return sum(2 if east_asian_width(char) in {"F", "W"} else 1 for char in text)

    left, right = comparison.columns()
    left_width = max(map(width, left))
    rows = "\n".join(f"{a}{' ' * (left_width - width(a) + 3)}{b}" for a, b in zip(left, right))
    return f"*{comparison.verdict()}*\n```\n{rows}\n```\n{comparison.cta()}"


class TelegramClient:
    def __init__(
        self,
        token: str,
        base_url: str = "https://api.telegram.org",
        *,
        bot_username: str | None = None,
    ):
        if not token or not re.fullmatch(r"[A-Za-z0-9_-]+(?::[A-Za-z0-9_-]+)?", token):
            raise ValueError("Invalid Telegram bot token")
        self._api = f"{base_url.rstrip('/')}/bot{quote(token, safe=':')}"
        self._username = bot_username.lstrip("@").casefold() if bot_username else None
        self._opener = build_opener(_NoRedirects())
        self._offset = 0

    def _call(self, method: str, body: dict, *, timeout: float = 10):
        try:
            request = Request(
                f"{self._api}/{method}",
                data=json.dumps(body, ensure_ascii=False).encode(),
                headers={"Content-Type": "application/json"},
            )
            with self._opener.open(request, timeout=timeout) as response:
                raw = response.read(_MAX_RESPONSE + 1)
            if len(raw) > _MAX_RESPONSE:
                raise TelegramError("Telegram response is too large")
            payload = json.loads(raw)
        except HTTPError as error:
            error.close()
            raise TelegramError("Telegram HTTP request failed") from None
        except (OSError, ValueError, http.client.HTTPException, RecursionError):
            raise TelegramError("Telegram request failed") from None
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            raise TelegramError("Telegram API rejected the request")
        return payload.get("result")

    def send(self, owner: str, text: Reply) -> None:
        prefix, _, chat_id = owner.partition(":")
        if prefix != "telegram" or not re.fullmatch(r"-?[0-9]+", chat_id):
            raise ValueError("Invalid Telegram chat owner")
        body = {"chat_id": int(chat_id), "link_preview_options": {"is_disabled": True}}
        if isinstance(text, Comparison):
            body.update(text=_markdown(text), parse_mode="Markdown")
        elif isinstance(text, Report):
            content = f"```\n{text.body}\n```" if text.code else re.sub(r"([_*`\[])", r"\\\1", text.body)
            body.update(text=f"*{text.title}*\n{content}", parse_mode="Markdown")
        else:
            body["text"] = text
        self._call("sendMessage", body)

    def _delete(self, chat_id: int, message_id: int) -> None:
        try:
            self._call("deleteMessage", {"chat_id": chat_id, "message_id": message_id})
        except TelegramError:
            pass

    def _command(self, text: str) -> str | None:
        parts = text.split(maxsplit=1)
        if not parts or not parts[0].startswith("/"):
            return None
        command, mention, username = parts[0].partition("@")
        if mention:
            if self._username is None:
                bot = self._call("getMe", {})
                if not isinstance(bot, dict) or not isinstance(bot.get("username"), str):
                    raise TelegramError("Telegram returned no bot username")
                self._username = bot["username"].casefold()
            if username.casefold() != self._username:
                return None
        return " ".join([command, *parts[1:]])

    def _incoming(self, update: dict) -> Incoming | None:
        message = update.get("message")
        if not isinstance(message, dict):
            return
        chat = message.get("chat")
        text = message.get("text", message.get("caption"))
        if not isinstance(chat, dict) or not isinstance(text, str):
            return
        chat_id, chat_type = chat.get("id"), chat.get("type")
        if type(chat_id) is not int or chat_type not in {"private", "group", "supergroup"}:
            return
        sender = message.get("from")
        if isinstance(sender, dict) and sender.get("is_bot") is True:
            return
        command = self._command(text)
        if command is None:
            return
        message_id = message.get("message_id")
        delete = partial(self._delete, chat_id, message_id) if type(message_id) is int else None
        owner = f"telegram:{chat_id}"
        message.clear()
        return Incoming(owner=owner, text=command, is_private=chat_type == "private",
                        delete=delete)

    def _reply(self, incoming: Incoming, route: Callable[[Incoming], Reply]) -> None:
        try:
            reply = route(incoming)
            if reply:
                self.send(incoming.owner, reply)
        except Exception:
            logger.warning("Telegram message processing failed")

    def _poll(self, accept: Callable[[Incoming], bool], long_poll: int) -> int:
        updates = self._call(
            "getUpdates", {"offset": self._offset, "timeout": long_poll, "limit": 20,
                           "allowed_updates": ["message"]},
            timeout=long_poll + 10,
        )
        if not isinstance(updates, list):
            raise TelegramError("Telegram returned invalid updates")
        handled = 0
        for update in updates:
            if not isinstance(update, dict) or type(update.get("update_id")) is not int:
                continue
            update_id = update["update_id"]
            if update_id < self._offset:
                continue
            try:
                incoming = self._incoming(update)
            except Exception:
                incoming = None
                logger.warning("Telegram message processing failed")
            finally:
                update.clear()
            if incoming is not None and not accept(incoming):
                break
            self._offset = update_id + 1
            handled += 1
        return handled

    def poll_once(self, route: Callable[[Incoming], Reply], *, long_poll: int = 25) -> int:
        def reply(incoming: Incoming) -> bool:
            self._reply(incoming, route)
            return True

        return self._poll(reply, long_poll)

    def run(self, route: Callable[[Incoming], Reply], stop_event: Event) -> None:
        # Each ready owner has one worker at a time. Other chats can keep issuing commands.
        capacity = BoundedSemaphore(32)
        changed = Lock()
        pending: dict[str, deque[Incoming]] = {}
        ready: SimpleQueue[str] = SimpleQueue()
        workers_done = Event()

        def enqueue(incoming: Incoming) -> bool:
            while not stop_event.is_set():
                if capacity.acquire(timeout=0.25):
                    with changed:
                        owner = incoming.owner
                        if owner not in pending:
                            pending[owner] = deque()
                            ready.put(owner)
                        pending[owner].append(incoming)
                    return True
            return False

        def worker() -> None:
            while not stop_event.is_set() and not workers_done.is_set():
                try:
                    owner = ready.get(timeout=0.25)
                except Empty:
                    continue
                with changed:
                    incoming = pending[owner].popleft()
                try:
                    self._reply(incoming, route)
                finally:
                    with changed:
                        if pending[owner]:
                            ready.put(owner)
                        else:
                            del pending[owner]
                    capacity.release()

        workers = [Thread(target=worker, daemon=True, name=f"telegram-command-{index}")
                   for index in range(4)]
        for thread in workers:
            thread.start()
        try:
            self._poll_until_stopped(enqueue, stop_event)
        finally:
            workers_done.set()
            for thread in workers:
                thread.join(timeout=0.25)

    def _poll_until_stopped(self, accept: Callable[[Incoming], bool], stop_event: Event) -> None:
        backoff = 1
        while not stop_event.is_set():
            try:
                self._poll(accept, 25)
            except TelegramError:
                logger.warning("Telegram polling failed. Retrying in %d seconds.", backoff)
                stop_event.wait(backoff)
                backoff = min(backoff * 2, 60)
            else:
                backoff = 1
