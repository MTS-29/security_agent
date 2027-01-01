"""Runs the real SDK against a local stand-in for the model endpoint."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytest.importorskip("agents")
import sdk_openai  # noqa: E402


class Tools:
    def seed_events(self):
        return [{"event_id": "real-1", "name": "StopLogging", "actor": "arn:aws:sts::111122223333:assumed-role/x/x"}]

    def list_tools(self):
        return [{"name": "ct_get_event", "description": "d", "input_schema": {
            "type": "object", "properties": {"event_id": {"type": "string"}}}}]

    def call(self, name, arguments):
        assert arguments == {"event_id": "real-1"}              # the ref was translated
        return {"is_error": False, "error_code": None, "structured": {"events": self.seed_events()}}


def reply(n, name, arguments):
    call = {"id": f"c{n}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)},
            "extra_content": {"google": {"thought_signature": f"sig{n}"}}}
    return {"id": "r", "object": "chat.completion", "created": 0, "model": "gemini",
            "choices": [{"index": 0, "finish_reason": "tool_calls",
                         "message": {"role": "assistant", "content": None, "tool_calls": [call]}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}}


def test_sdk_run_repairs_once_and_returns_real_ids():
    good = {"verdict": "confirmed", "severity": "high", "confidence": "high", "summary": "s",
            "findings": [{"code": "logging_tampered", "events": ["E1"]}]}
    queue = [reply(1, "ct_get_event", {"event_id": "E1"}),
             reply(2, "submit_report", {**good, "findings": [{"code": "logging_tampered", "events": ["E9"]}]}),
             reply(3, "submit_report", good)]
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
            body = json.dumps(queue.pop(0)).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    out = sdk_openai.investigate({"base_url": f"http://127.0.0.1:{server.server_port}/", "api_key": "x",
                                  "min_interval_s": 0}, Tools())
    server.shutdown()
    assert out["status"] == "COMPLETE" and out["report"]["findings"][0]["events"] == ["real-1"]
    assert out["usage"] == {"llm_calls": 3, "input_tokens": 30, "output_tokens": 6}
    assert "unknown_event_ref" in json.dumps(seen[2]["messages"])
    assert "sig1" in json.dumps(seen[1]["messages"])            # Gemini needs its signature sent back
