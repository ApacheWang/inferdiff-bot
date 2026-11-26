"""Feishu/Lark event callbacks and bot message delivery."""

import base64
import http.client
import json
import logging
import re
import time
from collections.abc import Callable
from hmac import compare_digest, digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import BoundedSemaphore, Lock
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .commands import Comparison, Incoming, Reply, Report


logger = logging.getLogger(__name__)
_MAX_REQUEST = 256 * 1024
_MAX_RESPONSE = 1024 * 1024
_RECENT_EVENT_LIMIT = 8192
_CHAT_ID = re.compile(r"[A-Za-z0-9_-]+")


class FeishuError(RuntimeError):
    """A Feishu API operation failed."""


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _comparison_card(comparison: Comparison) -> dict:
    columns = [
        {"tag": "column", "width": "weighted", "weight": 1,
         "elements": [{"tag": "markdown", "content": "\n".join([f"**{title}**", *lines])}]}
        for title, *lines in comparison.columns()
    ]
    return {
        "header": {"title": {"tag": "plain_text", "content": comparison.verdict()}},
        "elements": [
            {"tag": "column_set", "flex_mode": "bisect", "columns": columns},
            {"tag": "markdown", "content": comparison.cta()},
        ],
    }


class FeishuClient:
    def __init__(
        self,
        app_id: str = "",
        app_secret: str = "",
        *,
        api_base: str = "https://open.feishu.cn",
        webhook_url: str = "",
        webhook_chat_id: str = "",
        webhook_secret: str = "",
    ):
        if bool(app_id) != bool(app_secret):
            raise ValueError("Feishu app ID and app secret are both required")
        if bool(webhook_url) != bool(webhook_chat_id):
            raise ValueError("Feishu webhook URL and group chat ID are both required")
        if webhook_chat_id and not _CHAT_ID.fullmatch(webhook_chat_id):
            raise ValueError("Invalid Feishu webhook chat ID")
        self.app_id = app_id
        self._app_secret = app_secret
        self._api = api_base.rstrip("/")
        self._webhook_url = webhook_url
        self._webhook_chat_id = webhook_chat_id
        self._webhook_secret = webhook_secret
        self._opener = build_opener(_NoRedirects())
        self._lock = Lock()
        self._token = ""
        self._token_expiry = 0.0

    def _post(self, url: str, body: dict, *, token: str = "") -> dict:
        headers = {"Content-Type": "application/json; charset=utf-8"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            request = Request(url, data=json.dumps(body, ensure_ascii=False).encode(),
                              headers=headers)
            with self._opener.open(request, timeout=10) as response:
                raw = response.read(_MAX_RESPONSE + 1)
            if len(raw) > _MAX_RESPONSE:
                raise FeishuError("Feishu response is too large")
            payload = json.loads(raw)
        except HTTPError as error:
            error.close()
            raise FeishuError("Feishu HTTP request failed") from None
        except (OSError, ValueError, http.client.HTTPException, RecursionError):
            raise FeishuError("Feishu request failed") from None
        if not isinstance(payload, dict) or payload.get("code", payload.get("StatusCode")) != 0:
            raise FeishuError("Feishu API rejected the request")
        return payload

    def _access_token(self) -> str:
        if not self.app_id:
            raise FeishuError("Feishu app credentials are required for this conversation")
        with self._lock:
            now = time.monotonic()
            if now < self._token_expiry:
                return self._token
            payload = self._post(
                f"{self._api}/open-apis/auth/v3/tenant_access_token/internal",
                {"app_id": self.app_id, "app_secret": self._app_secret},
            )
            token, expires = payload.get("tenant_access_token"), payload.get("expire")
            if not isinstance(token, str) or not token or type(expires) is not int or expires <= 0:
                raise FeishuError("Feishu returned an invalid access token")
            self._token = token
            self._token_expiry = now + max(0, expires - 60)
            return token

    def _send_webhook(self, body: dict) -> None:
        if self._webhook_secret:
            timestamp = str(int(time.time()))
            key = f"{timestamp}\n{self._webhook_secret}".encode()
            signature = base64.b64encode(digest(key, b"", "sha256")).decode("ascii")
            body.update(timestamp=timestamp, sign=signature)
        self._post(self._webhook_url, body)

    def send(self, owner: str, text: Reply) -> None:
        service, _, chat_id = owner.partition(":")
        is_group = chat_id.startswith("group:")
        chat_id = chat_id.removeprefix("group:")
        if service != "feishu" or not _CHAT_ID.fullmatch(chat_id):
            raise ValueError("Invalid Feishu chat owner")
        if isinstance(text, Comparison):
            msg_type, content_name, content = "interactive", "card", _comparison_card(text)
        elif isinstance(text, Report):
            msg_type, content_name, content = "interactive", "card", {
                "header": {"title": {"tag": "plain_text", "content": text.title}},
                "elements": [{"tag": "div", "text": {"tag": "plain_text", "content": text.body}}],
            }
        else:
            msg_type, content_name, content = "text", "content", {"text": text}
        if is_group and self._webhook_url and chat_id == self._webhook_chat_id:
            self._send_webhook({"msg_type": msg_type, content_name: content})
            return
        self._post(
            f"{self._api}/open-apis/im/v1/messages?receive_id_type=chat_id",
            {"receive_id": chat_id, "msg_type": msg_type,
             "content": json.dumps(content, ensure_ascii=False)},
            token=self._access_token(),
        )


class _FeishuServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        logger.warning("Feishu callback connection failed")


def make_server(
    host: str,
    port: int,
    verification_token: str,
    route: Callable[[Incoming], Reply],
    client: FeishuClient,
) -> ThreadingHTTPServer:
    if not verification_token:
        raise ValueError("Feishu verification token is required")
    token_bytes = verification_token.encode()
    pending = BoundedSemaphore(8)
    seen_lock = Lock()
    seen: dict[str, None] = {}

    def verified(candidate) -> bool:
        return isinstance(candidate, str) and compare_digest(
            token_bytes, candidate.encode(errors="surrogatepass")
        )

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, format, *args):
            pass

        def _respond(self, status: int, data: dict) -> None:
            raw = json.dumps(data, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _dispatch(self, incoming: Incoming, event_id: str) -> None:
            if not pending.acquire(blocking=False):
                self._respond(503, {})
                return
            try:
                if event_id:
                    with seen_lock:
                        duplicate = event_id in seen
                        if not duplicate:
                            seen[event_id] = None
                            if len(seen) > _RECENT_EVENT_LIMIT:
                                del seen[next(iter(seen))]
                    if duplicate:
                        self._respond(200, {})
                        return
                # The check can take longer than Feishu's acknowledgment deadline.
                try:
                    self._respond(200, {})
                except OSError:
                    pass
                reply = route(incoming)
                if reply:
                    client.send(incoming.owner, reply)
            except Exception:
                logger.warning("Feishu message processing failed")
            finally:
                pending.release()

        def do_POST(self):
            if self.path != "/feishu":
                self._respond(404, {})
                return
            lengths = self.headers.get_all("Content-Length", [])
            try:
                if len(lengths) != 1 or self.headers.get("Transfer-Encoding"):
                    raise ValueError
                size = int(lengths[0])
                if size <= 0:
                    raise ValueError
                if size > _MAX_REQUEST:
                    self._respond(413, {})
                    return
                payload = json.loads(self.rfile.read(size))
            except (OSError, ValueError, RecursionError):
                self._respond(400, {})
                return
            if not isinstance(payload, dict):
                self._respond(400, {})
                return
            if payload.get("type") == "url_verification":
                if not verified(payload.get("token")):
                    self._respond(403, {})
                    return
                challenge = payload.get("challenge")
                if isinstance(challenge, str):
                    self._respond(200, {"challenge": challenge})
                else:
                    self._respond(400, {})
                return

            header = payload.get("header")
            if not isinstance(header, dict) or not verified(header.get("token")):
                self._respond(403, {})
                return
            if client.app_id and header.get("app_id", client.app_id) != client.app_id:
                self._respond(403, {})
                return
            if payload.get("schema") != "2.0" or header.get("event_type") != "im.message.receive_v1":
                self._respond(200, {})
                return
            event = payload.get("event")
            if not isinstance(event, dict):
                self._respond(400, {})
                return
            sender = event.get("sender")
            if isinstance(sender, dict) and sender.get("sender_type", "user") != "user":
                self._respond(200, {})
                return
            message = event.get("message")
            if not isinstance(message, dict) or message.get("message_type") != "text":
                self._respond(200, {})
                return
            chat_id, chat_type = message.get("chat_id"), message.get("chat_type")
            if (not isinstance(chat_id, str) or not _CHAT_ID.fullmatch(chat_id)
                    or chat_type not in ("p2p", "group")):
                self._respond(400, {})
                return
            try:
                content = json.loads(message.get("content", ""))
            except (TypeError, ValueError, RecursionError):
                self._respond(400, {})
                return
            text = content.get("text") if isinstance(content, dict) else None
            if not isinstance(text, str):
                self._respond(400, {})
                return
            text = re.sub(r"^(?:\s*@_user_\d+\s+)+", "", text).lstrip()
            if not text.startswith("/"):
                self._respond(200, {})
                return
            is_private = chat_type == "p2p"
            owner = f"feishu:{chat_id}" if is_private else f"feishu:group:{chat_id}"
            event_id = message.get("message_id") or header.get("event_id")
            incoming = Incoming(owner=owner, text=text, is_private=is_private, delete=None)
            del payload, message, event, content, text
            self._dispatch(incoming, event_id if isinstance(event_id, str) else "")

    return _FeishuServer((host, port), Handler)
