"""Offline audit fixtures for native streaming formats."""

import json
import unittest

from app.audit import audit_sse


def sse(*events):
    return "\n\n".join(f"data: {json.dumps(event)}" for event in events)


def chat_delta(*tools, finish=None, choice=0):
    return {"choices": [{"index": choice, "delta": {"tool_calls": list(tools)}, "finish_reason": finish}]}


def tool(index, fragment, identity=None):
    call = {"index": index, "function": {"arguments": fragment}}
    if identity is not None:
        call["id"] = identity
        call["function"]["name"] = "lookup"
    return call


CHAT_USAGE = {"choices": [], "usage": {"prompt_tokens": 2, "completion_tokens": 0, "total_tokens": 2}}


class AuditTests(unittest.TestCase):
    def test_honest_fragmented_tools_in_distinct_choices_pass(self):
        snippet = sse(
            chat_delta(tool(0, '{"foo":', "call_first")),
            chat_delta(tool(0, "{}", "call_other"), finish="tool_calls", choice=1),
            chat_delta(tool(0, ' "bar"}'), finish="tool_calls"),
            CHAT_USAGE,
        ) + "\n\ndata: [DONE]\n"
        result = audit_sse(snippet)
        self.assertEqual((result.grade, result.findings), ("A+", ()))

    def test_d1_openai_stop_and_honest_length(self):
        for reason, expected in (("stop", ("D1",)), ("tool_calls", ("D1",)), ("length", ())):
            with self.subTest(reason=reason):
                result = audit_sse(sse(chat_delta(tool(0, '{"broken":', "call_x"), finish=reason), CHAT_USAGE))
                self.assertEqual(result.findings, expected)
                self.assertEqual(result.grade, "F" if expected else "A+")

    def test_d1_responses_completed_does_not_mask_truncated_delta(self):
        snippet = sse(
            {"type": "response.output_item.added", "output_index": 0,
             "item": {"id": "fc_0", "type": "function_call", "name": "lookup", "arguments": ""}},
            {"type": "response.function_call_arguments.delta", "output_index": 0,
             "item_id": "fc_0", "delta": '{"broken":'},
            {"type": "response.function_call_arguments.done", "output_index": 0,
             "item_id": "fc_0", "arguments": "{}"},
            {"type": "response.completed", "response": {"status": "completed", "usage": {"output_tokens": 2}}},
        )
        self.assertEqual(audit_sse(snippet).findings, ("D1",))

    def test_d1_responses_checks_final_arguments_even_when_streamed_arguments_were_complete(self):
        snippet = sse(
            {"type": "response.function_call_arguments.delta", "output_index": 0,
             "item_id": "fc_0", "delta": "{}"},
            {"type": "response.function_call_arguments.done", "output_index": 0,
             "item_id": "fc_0", "arguments": '{"broken":'},
            {"type": "response.completed", "response": {"status": "completed", "usage": {"output_tokens": 2}}},
        )
        self.assertEqual(audit_sse(snippet).findings, ("D1",))

    def test_d1_anthropic_end_turn_with_incomplete_input(self):
        snippet = sse(
            {"type": "content_block_start", "index": 0,
             "content_block": {"type": "tool_use", "id": "tool_0", "name": "lookup", "input": {}}},
            {"type": "content_block_delta", "index": 0,
             "delta": {"type": "input_json_delta", "partial_json": '{"broken":'}},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 2}},
            {"type": "message_stop"},
        )
        self.assertEqual(audit_sse(snippet).findings, ("D1",))

    def test_gemini_stop_with_structured_arguments_and_usage_passes(self):
        snippet = sse({"candidates": [{"index": 0, "finishReason": "STOP", "content": {"parts": [
            {"functionCall": {"name": "lookup", "args": {"query": "sample"}}},
            {"functionCall": {"name": "lookup", "args": {"query": "another"}}},
        ]}}], "usageMetadata": {"totalTokenCount": 4}})
        self.assertEqual(audit_sse(snippet).grade, "A+")

    def test_d2_literal_and_json_escaped_replacement_characters(self):
        chunk = {"choices": [{"delta": {"content": "broken\ufffd"}, "finish_reason": "stop"}]}
        escaped_arg = chat_delta(tool(0, r'{"foo":"\ufffd"}', "call_x"), finish="stop")
        for snippet in (sse(chunk, CHAT_USAGE), sse(chunk, CHAT_USAGE).replace(r"\ufffd", "\ufffd"),
                        sse(escaped_arg, CHAT_USAGE)):
            with self.subTest(snippet=snippet):
                self.assertEqual(audit_sse(snippet).findings, ("D2",))

    def test_d2_detects_replacement_character_inside_redacted_values(self):
        snippet = sse({"x-api-key": "synthetic-\ufffd-secret"}, CHAT_USAGE)
        for form, raw in enumerate((snippet, snippet.replace(r"\ufffd", "\ufffd"))):
            with self.subTest(form=form):
                result = audit_sse(raw)
                self.assertTrue(result.redacted)
                self.assertEqual(result.findings, ("D2",))

    def test_d3_detects_duplicate_index_in_one_chunk_and_conflicting_ids_across_chunks(self):
        cases = (
            sse(chat_delta(tool(0, "{}"), tool(0, "{}")), CHAT_USAGE),
            sse(chat_delta(tool(0, "{}", "call_first")), chat_delta(tool(0, "{}", "call_other")), CHAT_USAGE),
        )
        for snippet in cases:
            with self.subTest(snippet=snippet):
                self.assertEqual(audit_sse(snippet).findings, ("D3",))

    def test_d4_empty_null_and_missing_usage(self):
        for event in ({}, {"usage": None}, {"usage": {}}):
            with self.subTest(event=event):
                result = audit_sse(sse(chat_delta(finish="stop"), event) + "\ndata: [DONE]")
                self.assertEqual((result.grade, result.findings), ("F", ("D4",)))

    def test_sensitive_values_are_removed_and_snippet_is_never_represented(self):
        cases = (
            ("sk-short", sse({"choices": [{"delta": {"content": "sk-short payload-note"}}]}, CHAT_USAGE)),
            ("opaque-bearer", "Authorization: Bearer opaque-bearer\n" + sse(CHAT_USAGE)),
            ("header-secret", "x-api-key: header-secret\n" + sse(CHAT_USAGE)),
            ("space separated", sse({"x-api-key": "space separated"}, CHAT_USAGE)),
            ("escaped-secret", sse({"x-api-key": "escaped-secret"}, CHAT_USAGE)
             .replace("x-api-key", r"x\u002dapi\u002dkey")),
        )
        for form, (credential, snippet) in enumerate(cases):
            with self.subTest(credential_form=form):
                result = audit_sse(snippet)
                self.assertTrue(result.redacted)
                self.assertEqual(result.grade, "A+")
                self.assertNotIn(credential, repr(result))
                self.assertNotIn("payload-note", repr(result))

    def test_supports_multiline_frames_and_unseparated_pasted_data_lines(self):
        snippet = 'event: chunk\ndata: {"choices": [],\ndata: "usage": {"total_tokens": 12}}\n\ndata: [DONE]'
        self.assertEqual(audit_sse(snippet).grade, "A+")
        snippet = sse(chat_delta(finish="stop"), CHAT_USAGE).replace("\n\n", "\n")
        self.assertEqual(audit_sse(snippet).grade, "A+")

    def test_accepts_sse_byte_order_mark_and_carriage_return_delimiters(self):
        snippet = "\ufeff" + sse(chat_delta(tool(0, '{"broken":'), finish="stop"), CHAT_USAGE)
        for delimiter in ("\n", "\r\n", "\r"):
            with self.subTest(delimiter=delimiter):
                self.assertEqual(audit_sse(snippet.replace("\n", delimiter)).findings, ("D1",))

    def test_malformed_events_cannot_get_a_passing_grade(self):
        snippet = 'data: {bad json\n\n' + sse(CHAT_USAGE)
        result = audit_sse(snippet)
        self.assertTrue(result.malformed)
        self.assertEqual((result.grade, result.findings), ("F", ()))
