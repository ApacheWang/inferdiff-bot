"""Offline tests exercising the bot against real HTTP and SQLite connections."""

import hmac
import io
import json
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

from inferdiff.canary import C6_TARGET_TEXT

from app.checker import CheckResult, RelayChecker, UnsafeTarget, _doctor
from app.commands import Incoming, Router
from app.crypto import issue_pro_code
from app.feishu import FeishuClient, make_server
from app.scheduler import Watchdog
from app.storage import Store
from app.telegram import TelegramClient


MODEL = "relay-test-model"
SECRET = b"offline test signing secret only"
API_KEY = "sk-offline-key-N2YfKu4GvmzW"
WATCH_KEY = "sk-offline-watch-key-7kdxKzFbQ2"
BOT_TOKEN = "123456:mock-test-token"
VERIFY_TOKEN = "feishu-offline-token"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def read_json(self):
        return json.loads(self.rfile.read(int(self.headers["Content-Length"])))

    def send_json(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FakeRelay(Handler):
    """The lying relay truncates tool JSON while reporting a successful stop."""

    def do_POST(self):
        request = self.read_json()
        self.server.auth.append(self.headers.get("Authorization"))
        self.server.host_headers.append(self.headers["Host"])
        if self.path != "/v1/chat/completions":
            # The full doctor profile probes the optional Responses endpoint.
            self.send_json({}, 404)
            return

        prompt = request["messages"][0]["content"]
        finish = "stop"
        prompt_tokens, completion_tokens = 16, 2
        if "write_config" in prompt:
            deltas = [self.tool_delta(0, "write_config", '{"service_name":"api","desc')]
            finish = "stop" if self.server.lying else "length"
            completion_tokens = request["max_tokens"]
        elif "digits 42" in prompt:
            deltas = [{"content": "42"}]
        elif request.get("ignore_eos"):
            deltas = [{"content": "1 2 3 ... 96"}]
            finish = "length"
            completion_tokens = request["max_tokens"]
            if getattr(self.server, "clips_budget", False):
                completion_tokens //= 2
        elif "Reply OK." in prompt:
            deltas = [{"content": "OK"}]
            prompt_tokens = 420 if request.get("tools") else 12
        elif "node-a" in prompt:
            deltas = [
                self.tool_delta(i, "get_node_status", json.dumps({"node": node}))
                for i, node in enumerate(("node-a", "node-b"))
            ]
            finish = "tool_calls"
            completion_tokens = 24
        elif "原样逐字复述" in prompt:
            deltas = [{"content": C6_TARGET_TEXT}]
            completion_tokens = 16
        elif "01 through 25" in prompt:
            digits = ",".join(f"{i:02d}" for i in range(1, 26))
            deltas = [{"content": digits[i : i + 15]} for i in range(0, len(digits), 15)]
            completion_tokens = 50
        elif "[nonce:" in prompt:
            deltas = [{"content": "READY"}]
        else:
            self.send_json({}, 404)
            return

        deltas[0]["role"] = "assistant"
        chunks = [{"choices": [{"index": 0, "delta": d}]} for d in deltas]
        chunks.extend(
            [
                {"choices": [{"index": 0, "delta": {}, "finish_reason": finish}]},
                {
                    "choices": [],
                    "usage": {
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": completion_tokens,
                        "total_tokens": prompt_tokens + completion_tokens,
                    },
                },
            ]
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.end_headers()
        try:
            for index, chunk in enumerate(chunks):
                if index and len(deltas) > 4:
                    time.sleep(0.006)
                chunk.update(model=MODEL, system_fingerprint="fixed-backend")
                data = json.dumps(chunk, ensure_ascii=False).encode("utf-8")
                self.wfile.write(b"data: " + data + b"\n\n")
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
        except ConnectionError:
            # A client enforcing its response limit can close the stream early.
            pass

    @staticmethod
    def tool_delta(index, name, arguments):
        return {
            "tool_calls": [{
                "index": index,
                "id": f"call-{index}",
                "type": "function",
                "function": {"name": name, "arguments": arguments},
            }]
        }


class FakePlatforms(Handler):
    """Receives Bot API calls without contacting Telegram or Feishu."""

    def do_GET(self):
        args = {name: values[-1] for name, values in parse_qs(urlsplit(self.path).query).items()}
        self.handle_api(args)

    def do_POST(self):
        self.handle_api(self.read_json())

    def handle_api(self, args):
        path = urlsplit(self.path).path
        if path.startswith(f"/bot{BOT_TOKEN}/"):
            method = path.rsplit("/", 1)[-1]
            self.server.calls.append((method, args))
            if method == "getUpdates":
                offset = int(args.get("offset", 0))
                result = [u for u in self.server.updates if u["update_id"] >= offset]
                self.send_json({"ok": True, "result": result})
            elif method in {"sendMessage", "deleteMessage"}:
                self.send_json({"ok": True, "result": True})
            else:
                self.send_json({"ok": False}, 404)
        elif path == "/open-apis/auth/v3/tenant_access_token/internal":
            self.server.calls.append(("feishuToken", args))
            self.send_json({"code": 0, "tenant_access_token": "mock-tenant-token", "expire": 7200})
        elif path == "/open-apis/im/v1/messages":
            self.server.calls.append(("feishuSend", args))
            self.server.feishu_sent.set()
            self.send_json({"code": 0, "data": {"message_id": "om_reply"}})
        elif path == "/group-webhook":
            self.server.calls.append(("feishuWebhook", args))
            self.server.feishu_sent.set()
            self.send_json({"code": 0})
        else:
            self.send_json({}, 404)


def start_server(test, server):
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    test.addCleanup(thread.join, 5)
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return f"http://127.0.0.1:{server.server_address[1]}"


def post_json(url, payload):
    request = Request(url, data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=10) as response:
        return json.load(response)


class Clock:
    now = 1_900_000_000

    def __call__(self):
        return self.now

    def step(self, seconds=60):
        self.now += seconds


class BotTest(unittest.TestCase):
    def setUp(self):
        self.db = Path(self.enterContext(tempfile.TemporaryDirectory())) / "bot.sqlite"
        self.store = Store(self.db, SECRET)
        self.clock = Clock()
        self.honest = ThreadingHTTPServer(("127.0.0.1", 0), FakeRelay)
        self.honest.auth, self.honest.lying = [], False
        self.honest.host_headers = []
        self.honest_url = start_server(self, self.honest) + "/v1"
        self.liar = ThreadingHTTPServer(("127.0.0.1", 0), FakeRelay)
        self.liar.auth, self.liar.lying = [], True
        self.liar.host_headers = []
        self.liar_url = start_server(self, self.liar) + "/v1"
        self.platforms = ThreadingHTTPServer(("127.0.0.1", 0), FakePlatforms)
        self.platforms.updates, self.platforms.calls = [], []
        self.platforms.feishu_sent = threading.Event()
        self.api_base = start_server(self, self.platforms)
        self.telegram = TelegramClient(BOT_TOKEN, self.api_base)
        self.check = RelayChecker(allow_private=True)
        self.router = Router(self.store, self.check, SECRET, clock=self.clock)
        self.next_update = 100

    def send_telegram(self, text, *, chat_id=10, chat_type="private", router=None):
        update_id = self.next_update
        self.next_update += 1
        self.platforms.updates.append({
            "update_id": update_id,
            "message": {
                "message_id": update_id + 900,
                "chat": {"id": chat_id, "type": chat_type},
                "from": {"id": abs(chat_id), "is_bot": False},
                "text": text,
            },
        })
        self.assertEqual(self.telegram.poll_once((router or self.router).dispatch, long_poll=0), 1)
        self.assertEqual(str(self.telegram_messages()[-1]["chat_id"]), str(chat_id))
        return self.telegram_messages()[-1]["text"]

    def telegram_messages(self):
        return [body for method, body in self.platforms.calls if method == "sendMessage"]

    def start_feishu(self, router=None, *, custom_group=False):
        client = FeishuClient(
            "mock-feishu-app", "mock-feishu-secret", api_base=self.api_base,
            webhook_url=f"{self.api_base}/group-webhook" if custom_group else "",
            webhook_chat_id="oc_mock_group" if custom_group else "",
        )
        server = make_server("127.0.0.1", 0, VERIFY_TOKEN, (router or self.router).dispatch, client)
        return start_server(self, server) + "/feishu"

    def send_feishu(self, webhook, text, *, chat_type="p2p"):
        event_id = f"event-test-{self.next_update}"
        self.next_update += 1
        chat_id = "oc_mock_dm" if chat_type == "p2p" else "oc_mock_group"
        payload = {
            "schema": "2.0",
            "header": {"event_id": event_id, "event_type": "im.message.receive_v1", "token": VERIFY_TOKEN},
            "event": {
                "sender": {"sender_id": {"open_id": "ou_mock_sender"}, "sender_type": "user"},
                "message": {
                    "message_id": f"om_{event_id}", "chat_id": chat_id, "chat_type": chat_type,
                    "message_type": "text", "content": json.dumps({"text": text}),
                },
            },
        }
        start = len(self.platforms.calls)
        self.platforms.feishu_sent.clear()
        self.assertEqual(post_json(webhook, payload), {})
        self.assertTrue(self.platforms.feishu_sent.wait(10), "Feishu reply did not arrive")
        sent = [(method, body) for method, body in self.platforms.calls[start:]
                if method in ("feishuSend", "feishuWebhook")]
        self.assertEqual(len(sent), 1)
        method, body = sent[0]
        if method == "feishuSend":
            self.assertEqual(body["receive_id"], chat_id)
        return body

    def assert_key_off_disk(self, key, *, encrypted=False):
        files = list(self.db.parent.glob(self.db.name + "*"))
        self.assertIn(self.db, files)
        contents = b"".join(file.read_bytes() for file in files)
        self.assertNotIn(key.encode(), contents)
        if encrypted:
            self.assertIn(b"enc:v1:", contents)

    def assert_grade(self, text, grade):
        self.assertIn(f"Grade {grade}", text)
        self.assertRegex(text, r"TTFT[^\n]*\d+(?:\.\d+)?\s*ms")
        for number in range(1, 9):
            self.assertRegex(text, rf"\bC{number}\b")

    def activate(self, chat_id=10, expiry=None):
        code = issue_pro_code(SECRET, expiry or self.clock.now + 3600)
        self.assertTrue(code.startswith("IDPRO-"))
        text = self.send_telegram(f"/activate {code}", chat_id=chat_id)
        self.assertNotIn(code, text)
        self.assertNotRegex(text.lower(), r"invalid|expired")
        return code

    def watch(self, label="edge", chat_id=10, key=WATCH_KEY):
        text = self.send_telegram(
            f"/watch {label} {self.honest_url} {MODEL} {key} 1", chat_id=chat_id
        )
        self.assert_grade(text, "A+")
        self.assertNotIn(key, text)
        return self.store.list_monitors(f"telegram:{chat_id}")[-1].id

    def test_start_and_language(self):
        welcome = self.send_telegram("/start")
        for command in ("/check", "--protocol", "/audit", "/compare", "/activate", "/watch",
                        "/monitors", "/unwatch", "/status", "/export", "/lang"):
            self.assertIn(command, welcome)
        self.assertRegex(welcome.lower(), r"private|dm")
        self.send_telegram("/lang zh")
        help_zh = self.send_telegram("/help")
        self.assertRegex(help_zh, "[\u4e00-\u9fff]")
        for command in ("/compare", "/audit", "/status", "/export", "--protocol"):
            self.assertIn(command, help_zh)
        self.assertNotRegex(self.send_telegram("/help", chat_id=20), "[\u4e00-\u9fff]")
        self.send_telegram("/lang en")
        self.assertEqual(self.send_telegram("/start"), welcome)

    def test_native_check_flags_keep_keyless_group_checks_available(self):
        for protocol, probe in (("anthropic", "C9"), ("gemini", "C10")):
            with self.subTest(protocol=protocol):
                result = CheckResult("A+", ("PASS",), probe_ids=(probe,))
                with patch.object(self.router, "check", return_value=result) as check:
                    reply = self.send_telegram(
                        f"/check {self.honest_url} {MODEL} --protocol {protocol}",
                        chat_id=-100, chat_type="supergroup",
                    )
                    self.assertIn(f"{probe} PASS", reply)
                    self.assertNotIn("C1 ", reply)
                    check.assert_called_once_with(self.honest_url, MODEL, None, protocol=protocol)
                    reply = self.send_telegram(
                        f"/check --protocol {protocol} {self.honest_url} {MODEL} {API_KEY}",
                        chat_id=-100, chat_type="supergroup",
                    )
                    self.assertIn("DM", reply)
                    self.assertNotIn(API_KEY, reply)
                    self.assertEqual(check.call_count, 1)

    def test_audit_is_offline_on_both_platforms_and_keeps_raw_sse_out_of_replies(self):
        webhook = self.start_feishu(custom_group=True)
        snippet = (
            "x-api-key: opaque-audit-secret\n"
            'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":'
            '{"arguments":"{\\"value\\":"}}]},"finish_reason":"stop"}]}\n\n'
            'data: {"usage":{"total_tokens":8},"choices":[]}\n\n'
            "data: [DONE]"
        )
        command = f"/audit\n{snippet}\n: Bearer audit-bearer-secret {API_KEY}"
        start = len(self.platforms.calls)
        output = io.StringIO()
        with patch.object(self.router, "check", side_effect=AssertionError("audit is offline")):
            with redirect_stderr(output), redirect_stdout(output):
                telegram = self.send_telegram(command, chat_id=-100, chat_type="supergroup")
                feishu = self.send_feishu(webhook, f"@_user_1 {command}", chat_type="group")
        self.assertEqual(feishu["msg_type"], "interactive")
        self.assertEqual(self.telegram_messages()[-1].get("parse_mode"), "Markdown")
        for reply in (telegram, json.dumps(feishu["card"], ensure_ascii=False)):
            self.assertIn("Grade F", reply)
            self.assertIn("D1", reply)
            self.assertNotIn("D4", reply)
        self.assertEqual([method for method, _ in self.platforms.calls[start:]],
                         ["getUpdates", "sendMessage", "feishuWebhook"])
        for secret in ("opaque-audit-secret", "audit-bearer-secret", API_KEY):
            self.assertNotIn(secret, repr(self.platforms.calls))
            self.assertNotIn(secret, output.getvalue())
            self.assert_key_off_disk(secret)
        self.assertFalse(self.honest.auth)

    def test_status_and_export_use_only_the_current_chat_and_sanitized_watch_data(self):
        self.activate()
        expiry = self.clock.now + 7200
        feishu_owner = "feishu:oc_mock_dm"
        self.store.activate(feishu_owner, expiry)
        self.store.add_monitor(feishu_owner, "feishu-edge", self.liar_url, MODEL, API_KEY, 1, self.clock())
        monitor = self.store.add_monitor(
            "telegram:10", "edge_*", self.honest_url, MODEL, WATCH_KEY, 1, self.clock()
        )
        self.store.record_run(monitor, CheckResult("A+", ("PASS",)), self.clock(), 0, initial=True)
        self.clock.step()
        monitor, = self.store.claim_due(self.clock())
        self.assertEqual(monitor.owner, "telegram:10")
        self.store.record_run(monitor, CheckResult("F", ("FAIL",)), self.clock(), 1)
        webhook = self.start_feishu()
        with patch.object(self.router, "check", side_effect=AssertionError("summary is offline")):
            status = self.send_telegram("/status")
            self.assertEqual(self.telegram_messages()[-1].get("parse_mode"), "Markdown")
            export = self.send_telegram("/export")
            self.assertEqual(self.telegram_messages()[-1].get("parse_mode"), "Markdown")
            other_chat = self.send_telegram("/status", chat_id=20)
            feishu_status = self.send_feishu(webhook, "/status")
            feishu_export = self.send_feishu(webhook, "/export")
        self.assertIn(r"edge\_\*", status)
        for phrase in ("Grade F", "FAIL", "50.0%", "Consecutive failures 1", "Last checked", "UTC", "Pro active"):
            self.assertIn(phrase, status)
        self.assertNotIn("feishu-edge", status)
        self.assertNotIn("edge", other_chat)
        exported = json.loads(export.split("```")[1].strip())
        self.assertEqual(exported["monitors"][0]["label"], "edge_*")
        self.assertEqual(exported["monitors"][0]["uptime_pct"], 50.0)
        for card in (feishu_status, feishu_export):
            self.assertEqual(card["msg_type"], "interactive")
            self.assertIn("feishu-edge", card["content"])
            self.assertNotIn("edge_*", card["content"])
        for report in (status, export, other_chat, feishu_status["content"], feishu_export["content"]):
            for value in (WATCH_KEY, API_KEY, self.honest_url, self.liar_url, MODEL):
                self.assertNotIn(value, report)

    def test_export_fits_telegram_with_ten_max_length_labels(self):
        self.activate()
        label = "`" * 80
        for _ in range(10):
            monitor = self.store.add_monitor(
                "telegram:10", label, self.honest_url, MODEL, WATCH_KEY, 1, self.clock()
            )
            self.store.record_run(monitor, CheckResult("A+", ("PASS",)), self.clock(), 0, initial=True)
        export = self.send_telegram("/export")
        self.assertLessEqual(len(export.encode("utf-16-le")) // 2, 4096)
        _, body, _ = export.split("```")
        self.assertEqual([row["label"] for row in json.loads(body)["monitors"]], [label] * 10)

    def test_group_key_refusal_deletes_without_probing(self):
        for command in (
            f"/check {self.honest_url} {MODEL} {API_KEY}",
            f"/watch edge {self.honest_url} {MODEL} {WATCH_KEY}",
            f"/check {self.honest_url}?token={API_KEY} {MODEL}",
        ):
            with self.subTest(command=command.split()[0]):
                start = len(self.platforms.calls)
                reply = self.send_telegram(command, chat_id=-100, chat_type="supergroup")
                self.assertRegex(reply.lower(), r"private|dm")
                methods = [method for method, _ in self.platforms.calls[start:]]
                self.assertEqual(methods, ["getUpdates", "deleteMessage", "sendMessage"])
        self.assertFalse(self.honest.auth)
        self.assertNotIn(API_KEY, repr(self.platforms.calls))
        self.assertNotIn(WATCH_KEY, repr(self.platforms.calls))

    def test_dm_check_reports_real_grades_and_is_ephemeral(self):
        output = io.StringIO()
        with redirect_stderr(output), redirect_stdout(output):
            good = self.send_telegram(f"/check {self.honest_url} {MODEL} {API_KEY}")
            bad = self.send_telegram(f"/check {self.liar_url} {MODEL} {API_KEY}")
        self.assert_grade(good, "A+")
        self.assert_grade(bad, "F")
        self.assertRegex(bad, r"(?m)^.*C1\b.*FAIL")
        self.assertIn("1 P0", bad)
        self.assertEqual(set(self.honest.auth), {f"Bearer {API_KEY}"})
        self.assertEqual(set(self.liar.auth), {f"Bearer {API_KEY}"})
        self.assertEqual(
            len([body for method, body in self.platforms.calls if method == "deleteMessage"]), 2
        )
        self.assertNotIn(API_KEY, output.getvalue())
        self.assertNotIn(API_KEY, repr(self.platforms.calls))
        self.assert_key_off_disk(API_KEY)
        with closing(sqlite3.connect(self.db)) as conn:
            for table in ("monitors", "runs"):
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)

    def test_compare_telegram_and_feishu_report_honest_winner_without_leaking_keys(self):
        self.liar.clips_budget = True
        command = f'/compare {self.honest_url} "{MODEL} custom" {API_KEY} | {self.liar_url} {MODEL} {WATCH_KEY}'
        webhook = self.start_feishu()
        output = io.StringIO()
        with redirect_stderr(output), redirect_stdout(output):
            text = self.send_telegram(command)
            sent = self.send_feishu(webhook, command)

        self.assertEqual(self.telegram_messages()[-1].get("parse_mode"), "Markdown")
        self.assertEqual(sent["msg_type"], "interactive")
        card = json.loads(sent["content"])
        elements = card.get("elements", card.get("body", {}).get("elements", []))
        columns, = (element["columns"] for element in elements if element["tag"] == "column_set")
        self.assertEqual(len(columns), 2)
        self.assertIn("A+", json.dumps(columns[0]))
        self.assertRegex(json.dumps(columns[1]), r"Grade[^\w]+F\b")
        card_text = json.dumps(card, ensure_ascii=False)
        for report in (text, card_text):
            for field in ("Winner: A", "Relay A", "Relay B", "A+", "Passed", "Effective TTFT", "P0", "P1",
                          "/watch", "/redeem", "IDPRO-..."):
                self.assertIn(field, report)
            self.assertIn("8/8", report)
            self.assertIn("6/8", report)
            self.assertRegex(report, r"P0[^\w\n]*C1\b")
            self.assertRegex(report, r"P1[^\w\n]*C3\b")
            self.assertRegex(report, r"\d+(?:\.\d+)?\s*ms\b")
            self.assertNotIn(self.honest_url, report)
            self.assertNotIn(self.liar_url, report)
            self.assertNotIn(MODEL, report)
        self.assertEqual(set(self.honest.auth), {f"Bearer {API_KEY}"})
        self.assertEqual(set(self.liar.auth), {f"Bearer {WATCH_KEY}"})
        self.assertEqual(sum(method == "deleteMessage" for method, _ in self.platforms.calls), 1)
        for key in (API_KEY, WATCH_KEY):
            self.assertNotIn(key, text)
            self.assertNotIn(key, sent["content"])
            self.assertNotIn(key, output.getvalue())
            self.assertNotIn(key, repr(self.platforms.calls))
            self.assert_key_off_disk(key)
        with closing(sqlite3.connect(self.db)) as conn:
            for table in ("monitors", "runs"):
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)

    def test_compare_rejects_private_url_in_either_position(self):
        restricted = Router(self.store, RelayChecker(allow_private=False), SECRET, clock=self.clock)
        webhook = self.start_feishu(restricted)
        public = "https://mock-relay.invalid/v1"
        for left, right in ((self.honest_url, public), (public, self.liar_url), (public, "http://10.1.2.3/v1")):
            with self.subTest(left=left, right=right):
                command = f"/compare {left} {MODEL} | {right} {MODEL}"
                telegram = self.send_telegram(command, router=restricted)
                feishu = self.send_feishu(webhook, command)
                self.assertEqual(feishu["msg_type"], "text")
                for reply in (telegram, json.loads(feishu["content"])["text"]):
                    self.assertIn("Blocked relay URL", reply)
                    self.assertNotIn("Winner", reply)
        self.assertFalse(self.honest.auth)
        self.assertFalse(self.liar.auth)

    def test_compare_rejects_literal_key_in_other_relay_metadata(self):
        key = "opaque%2Fcredential"
        for field, other in (("url", f"{self.liar_url}/{key} {MODEL}"), ("model", f"{self.liar_url} {key}")):
            with self.subTest(field=field):
                reply = self.send_telegram(f"/compare {self.honest_url} {MODEL} {key} | {other}")
                self.assertIn("API-key field", reply)
                self.assertNotIn(key, reply)
        self.assertEqual(len(self.honest.auth) + len(self.liar.auth), 0)
        self.assert_key_off_disk(key)

    def test_compare_group_refuses_key_on_either_side(self):
        webhook = self.start_feishu()
        # Arbitrary bearer tokens need the same protection as recognizable sk- keys.
        token = "unprefixed-compare-token"
        for left, right in ((f" {token}", ""), ("", f" {token}")):
            with self.subTest(left_key=bool(left)):
                command = f"/compare {self.honest_url} {MODEL}{left} | {self.liar_url} {MODEL}{right}"
                start = len(self.platforms.calls)
                telegram = self.send_telegram(command, chat_id=-100, chat_type="supergroup")
                methods = [method for method, _ in self.platforms.calls[start:]]
                self.assertEqual(methods, ["getUpdates", "deleteMessage", "sendMessage"])
                feishu = self.send_feishu(webhook, command, chat_type="group")
                self.assertEqual(feishu["msg_type"], "text")
                for reply in (telegram, json.loads(feishu["content"])["text"]):
                    self.assertRegex(reply.lower(), r"private|dm")
        self.assertFalse(self.honest.auth)
        self.assertFalse(self.liar.auth)
        self.assertNotIn(token, repr(self.platforms.calls))

    def test_compare_keyless_groups_can_report_b_winner_and_tie(self):
        webhook = self.start_feishu(custom_group=True)
        with patch.dict("os.environ", {"OPENAI_API_KEY": API_KEY}):
            reverse = f"/compare {self.liar_url} {MODEL} | {self.honest_url} {MODEL}"
            text = self.send_telegram(reverse, chat_id=-100, chat_type="supergroup")
            equal = f"@_user_1 /compare {self.honest_url} {MODEL} | {self.honest_url} {MODEL}"
            sent = self.send_feishu(webhook, equal, chat_type="group")
        self.assertIn("Winner: B", text)
        self.assertEqual(sent["msg_type"], "interactive")
        self.assertIn("Winner: Tie", json.dumps(sent["card"]))
        self.assertEqual([method for method, _ in self.platforms.calls if method.startswith("feishu")],
                         ["feishuWebhook"])
        self.assertNotIn("deleteMessage", [method for method, _ in self.platforms.calls])
        self.assertEqual(set(self.honest.auth), {None})
        self.assertEqual(set(self.liar.auth), {None})

    def test_redeem_alias_activates_pro_without_echoing_code(self):
        expiry = self.clock.now + 3600
        code = issue_pro_code(SECRET, expiry)
        reply = self.send_telegram(f"/redeem {code}")
        self.assertIn("Pro active", reply)
        self.assertEqual(self.store.license_expiry("telegram:10"), expiry)
        self.assertEqual(sum(method == "deleteMessage" for method, _ in self.platforms.calls), 1)
        self.assertNotIn(code, repr(self.platforms.calls))

    def test_private_urls_are_rejected_before_network_io(self):
        restricted = Router(
            self.store, RelayChecker(allow_private=False), SECRET, clock=self.clock
        )
        for url in (
            self.honest_url,
            "http://localhost/v1",
            "http://10.1.2.3/v1",
            "http://172.16.1.2/v1",
            "http://192.168.1.2/v1",
            "http://169.254.169.254/v1",
            "http://100.64.1.2/v1",
            "http://[::ffff:127.0.0.1]/v1",
            "http://[fe80::1]/v1",
        ):
            with self.subTest(url=url):
                reply = self.send_telegram(f"/check {url} {MODEL}", router=restricted)
                self.assertRegex(reply.lower(), r"private|blocked|public")
                self.assertNotIn("Grade", reply)
        self.assertFalse(self.honest.auth)

    def test_dns_is_validated_once_and_connections_use_pinned_addresses(self):
        hostname, port = "mock-relay.invalid", self.honest.server_port
        target = f"http://{hostname}:{port}/v1"
        loopback = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))
        public = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", port))
        with patch("app.checker.socket.getaddrinfo", return_value=[public, loopback]):
            with self.assertRaises(UnsafeTarget):
                _doctor(target, MODEL, API_KEY, False, 2)
        self.assertFalse(self.honest.auth)

        with patch("app.checker.socket.getaddrinfo", side_effect=([loopback],)) as resolve:
            report = _doctor(target, MODEL, None, True, 2)
        resolve.assert_called_once_with(
            hostname, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
        self.assertEqual(report.grade, "A+")
        self.assertGreater(len(self.honest.host_headers), 8)
        self.assertEqual(set(self.honest.host_headers), {f"{hostname}:{port}"})

    def test_unkeyed_check_ignores_operator_openai_key(self):
        with patch.dict("os.environ", {"OPENAI_API_KEY": API_KEY}):
            reply = self.send_telegram(f'/check {self.honest_url} "{MODEL} extra"',
                                       chat_id=-100, chat_type="supergroup")
        self.assert_grade(reply, "A+")
        self.assertEqual(set(self.honest.auth), {None})
        self.assert_key_off_disk(API_KEY)

    def test_wire_budget_fails_without_reporting_a_relay_p0(self):
        with patch("app.checker.MAX_WIRE_BYTES", 32):
            report = _doctor(self.honest_url, MODEL, None, True, 2)
        self.assertEqual(report.grade, "F")
        self.assertEqual(report.p0_count, 0)

    def test_cloud_activation_accepts_signed_code_and_expires(self):
        expires = self.clock.now + 120
        message = f"IDPRO-{expires}-{'a' * 32}"
        cloud_key = hmac.digest(SECRET, b"inferdiff-cloud/license/v1", "sha256")
        code = f"{message}-{hmac.digest(cloud_key, message.encode(), 'sha256').hex()}"
        tampered = code[:-1] + ("1" if code.endswith("0") else "0")
        self.assertIn("Invalid", self.send_telegram(f"/activate {tampered}"))
        self.assertIn("Pro active", self.send_telegram(f"/activate {code}"))
        self.assertEqual(self.store.license_expiry("telegram:10"), expires)
        self.clock.step(120)
        self.assertIn("expired", self.send_telegram("/status").lower())
        self.assertIn("Invalid", self.send_telegram(f"/activate {code}"))
        self.assertNotIn(code, repr(self.platforms.calls))

    def test_pro_watch_encryption_failure_cooldown_and_recovery(self):
        command = f"/watch edge {self.honest_url} {MODEL} {WATCH_KEY} 1"
        reply = self.send_telegram(command)
        self.assertIn("Pro", reply)
        self.assertNotIn(WATCH_KEY, reply)
        self.assertFalse(self.honest.auth)
        self.assertFalse(self.store.list_monitors("telegram:10"))
        self.activate()
        # Keep a reader open across the write so the credential's WAL page is
        # still present when we scan the database bytes.
        with closing(sqlite3.connect(self.db)) as reader:
            reader.execute("BEGIN")
            self.assertEqual(reader.execute("SELECT count(*) FROM monitors").fetchone()[0], 0)
            monitor_id = self.watch()
            self.assertTrue(self.db.with_name(self.db.name + "-wal").is_file())
            self.assert_key_off_disk(WATCH_KEY, encrypted=True)
        self.assert_key_off_disk(WATCH_KEY, encrypted=True)
        self.assertEqual(set(self.honest.auth), {f"Bearer {WATCH_KEY}"})

        watchdog = Watchdog(
            self.store, self.check, self.telegram.send, clock=self.clock, cooldown_seconds=300
        )
        start = len(self.telegram_messages())
        self.assertEqual(watchdog.run_once(), 0)
        for lying in (True, True, False):
            self.honest.lying = lying
            self.clock.step()
            self.assertEqual(watchdog.run_once(), 1)
        self.assertEqual(
            [(str(message["chat_id"]), message["text"]) for message in self.telegram_messages()[start:]],
            [
                ("10", f"🚨 FAIL · edge (#{monitor_id}) · Grade F · 1 P0"),
                ("10", f"✅ RECOVERED · edge (#{monitor_id}) · Grade A+"),
            ],
        )
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(
                conn.execute("SELECT chat_id, monitor_id, status FROM runs ORDER BY id").fetchall(),
                [("telegram:10", monitor_id, status) for status in ("PASS", "FAIL", "FAIL", "PASS")],
            )
        self.assert_key_off_disk(WATCH_KEY, encrypted=True)
        self.assertNotIn(WATCH_KEY, repr(self.platforms.calls))

    def test_chat_tenant_isolation(self):
        self.activate()
        monitor_id = self.watch("edge-private")
        self.activate(chat_id=20)
        self.assertNotIn("edge-private", self.send_telegram("/monitors", chat_id=20))
        self.send_telegram(f"/unwatch {monitor_id}", chat_id=20)
        self.assertIn("edge-private", self.send_telegram("/monitors"))
        self.assertFalse(self.store.list_monitors("telegram:20"))
        self.assertNotIn(
            "edge-private", self.router.dispatch(Incoming("feishu:10", "/monitors"))
        )
        self.send_telegram(f"/unwatch {monitor_id}")
        self.assertFalse(self.store.list_monitors("telegram:10"))

    def test_watch_quota_is_per_chat(self):
        self.activate()
        for i in range(10):
            self.store.add_monitor(
                "telegram:10", f"edge-{i}", self.honest_url, MODEL, WATCH_KEY, 1, self.clock()
            )
        self.assertIn("10/10", self.send_telegram("/status"))
        denied = self.send_telegram(f"/watch overflow {self.honest_url} {MODEL} {WATCH_KEY} 1")
        self.assertIn("limit", denied.lower())
        self.assertFalse(self.honest.auth)
        self.activate(chat_id=20)
        self.watch(chat_id=20)
        self.assertEqual(len(self.store.list_monitors("telegram:10")), 10)
        self.assertEqual(len(self.store.list_monitors("telegram:20")), 1)

    def test_feishu_verification_and_check_dispatch(self):
        webhook = self.start_feishu()
        challenge = {"type": "url_verification", "token": VERIFY_TOKEN, "challenge": "challenge123"}
        self.assertEqual(post_json(webhook, challenge), {"challenge": "challenge123"})
        with self.assertRaises(HTTPError) as error:
            post_json(webhook, {**challenge, "token": "invalid"})
        error.exception.close()
        self.assertIn(error.exception.code, (401, 403))

        sent = self.send_feishu(webhook, f"/check {self.honest_url} {MODEL}")
        self.assert_grade(json.loads(sent["content"])["text"], "A+")
        sent = self.send_feishu(webhook, f"/check {self.honest_url} {MODEL} {API_KEY}", chat_type="group")
        self.assertRegex(json.loads(sent["content"])["text"].lower(), r"private|dm")
        self.assertEqual(set(self.honest.auth), {None})
        self.assertNotIn(API_KEY, repr(self.platforms.calls))

    def test_feishu_watchdog_uses_the_private_chat(self):
        owner = "feishu:oc_mock_dm"
        client = FeishuClient(
            "mock-feishu-app", "mock-feishu-secret", api_base=self.api_base,
            webhook_url=f"{self.api_base}/unavailable-webhook", webhook_chat_id="oc_mock_dm",
        )
        code = issue_pro_code(SECRET, self.clock.now + 3600)
        self.assertIn("Pro active", self.router.dispatch(Incoming(owner, f"/activate {code}")))
        reply = self.router.dispatch(Incoming(owner, f"/watch edge {self.honest_url} {MODEL} {WATCH_KEY} 1"))
        self.assert_grade(reply, "A+")
        monitor = self.store.list_monitors(owner)[0]
        self.clock.step()
        self.honest.lying = True
        watchdog = Watchdog(self.store, self.check, client.send, clock=self.clock)
        self.assertEqual(watchdog.run_once(), 1)
        sent = [args for method, args in self.platforms.calls if method == "feishuSend"]
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["receive_id"], "oc_mock_dm")
        self.assertEqual(json.loads(sent[0]["content"])["text"],
                         f"🚨 FAIL · edge (#{monitor.id}) · Grade F · 1 P0")


if __name__ == "__main__":
    unittest.main()
