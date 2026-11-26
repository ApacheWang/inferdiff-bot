"""Native protocol checks against local SSE relays under both inferdiff versions."""

import json
import tempfile
import unittest
from http.server import ThreadingHTTPServer
from inspect import signature
from pathlib import Path
from unittest.mock import patch

from inferdiff import run_doctor

from app import checker
from app.commands import Incoming, Router
from app.storage import Store
from test_bot import Handler, start_server


NATIVE_DOCTOR = "protocol" in signature(run_doctor).parameters
ANTHROPIC_STREAM = (
    {"type": "message_start", "message": {"model": "claude-test", "usage": {"input_tokens": 8}}},
    {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "1\n2\n"}},
    {"type": "content_block_stop", "index": 0},
    {"type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 32}},
    {"type": "message_stop"},
)
GEMINI_STREAM = ({
    "candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": "[\"北\",\"🌐\","}]},
                    "finishReason": "MAX_TOKENS"}],
    "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 32, "totalTokenCount": 42},
},)


class FakeNativeRelay(Handler):
    def do_POST(self):
        request = self.read_json()
        self.server.requests.append((self.path, self.headers, request))
        if self.path == "/v1/messages":
            stream = ANTHROPIC_STREAM
        elif self.path == "/v1beta/models/gemini-test:streamGenerateContent?alt=sse":
            stream = GEMINI_STREAM
        else:
            self.send_json({}, 404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for event in stream:
            prefix = f"event: {event['type']}\n" if "type" in event else ""
            self.wfile.write(f"{prefix}data: {json.dumps(event, ensure_ascii=False)}\n\n".encode())


class NativeProtocolTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        secret = b"local native protocol test secret"
        self.router = Router(Store(root / "native.sqlite", secret), checker.RelayChecker(allow_private=True), secret)

    def check_native(self, protocol, model, probe, path, auth_header, credential):
        def dispatch(url):
            command = f"/check {url} {model}"
            if credential is not None:
                command += f" {credential}"
            return self.router.dispatch(Incoming("telegram:1", f"{command} --protocol {protocol}"))

        if not NATIVE_DOCTOR:
            with patch("app.checker.subprocess.run") as worker:
                reply = dispatch("https://relay.example")
            worker.assert_not_called()
            self.assertIn("requires inferdiff >= 0.2", reply)
            self.assertRegex(reply, r"[\u4e00-\u9fff]")
            if credential is not None:
                self.assertNotIn(credential, reply)
            return None

        relay = ThreadingHTTPServer(("127.0.0.1", 0), FakeNativeRelay)
        relay.requests = []
        url = start_server(self, relay)
        with patch.dict("os.environ", {"ANTHROPIC_API_KEY": "unused", "GEMINI_API_KEY": "unused",
                                       "GOOGLE_API_KEY": "unused", "OPENAI_API_KEY": "unused"}):
            reply = dispatch(url)
        self.assertIn("Grade A+", reply)
        self.assertIn(f"{probe} PASS", reply)
        self.assertNotIn("C1 ", reply)
        if credential is not None:
            self.assertNotIn(credential, reply)
        (request_path, headers, body), = relay.requests
        self.assertEqual(request_path, path)
        self.assertEqual(headers.get(auth_header), credential)
        self.assertIsNone(headers.get("Authorization"))
        return headers, body

    def test_anthropic_uses_native_messages_sse_or_is_unavailable(self):
        result = self.check_native("anthropic", "claude-test", "C9", "/v1/messages", "x-api-key", "$literal-key")
        if result is not None:
            headers, body = result
            self.assertEqual(headers.get("anthropic-version"), "2023-06-01")
            self.assertEqual(body["model"], "claude-test")
            self.assertIs(body["stream"], True)

    def test_gemini_uses_native_stream_generate_content_or_is_unavailable(self):
        result = self.check_native("gemini", "gemini-test", "C10",
                                   "/v1beta/models/gemini-test:streamGenerateContent?alt=sse",
                                   "x-goog-api-key", "offline-gemini-key")
        if result is not None:
            _, body = result
            self.assertEqual(body["generationConfig"]["maxOutputTokens"], 32)
            self.assertEqual(body["contents"][0]["role"], "user")

    def test_keyless_native_requests_do_not_inherit_operator_api_keys(self):
        self.check_native("anthropic", "claude-test", "C9", "/v1/messages", "x-api-key", None)
        self.check_native("gemini", "gemini-test", "C10", "/v1beta/models/gemini-test:streamGenerateContent?alt=sse",
                          "x-goog-api-key", None)

    def test_native_checks_block_private_targets_before_starting_worker(self):
        check = checker.RelayChecker()
        expected = checker.UnsafeTarget if NATIVE_DOCTOR else checker.ProtocolUnavailable
        for protocol in ("anthropic", "gemini"):
            with self.subTest(protocol=protocol), patch("app.checker.subprocess.run") as worker:
                with self.assertRaises(expected):
                    check("http://127.0.0.1/v1", "test-model", None, protocol=protocol)
                worker.assert_not_called()
