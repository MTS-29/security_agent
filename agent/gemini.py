"""Gemini back-end for development (free tier). Same interface as llm.py. Claude stays the target.

Needs GEMINI_API_KEY in the environment. Never put the key in a file in the repo.
Free-tier data may be used by Google, so send it only the scrubbed, ref-only ledger view.
"""
import json
import os
import ssl
import time
import urllib.error
import urllib.request

from llm import LLMError, LLMResponse, Message, Usage

MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.1-flash-lite")
BASE = "https://generativelanguage.googleapis.com/v1beta/models"
REFUSALS = {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "RECITATION", "SPII"}


def to_content(message):
    if message.role == "assistant" and message.native is not None:
        return message.native                       # keeps Gemini's thought signatures
    parts = []
    for b in sorted(message.blocks, key=lambda b: b["kind"] != "tool_result"):
        if b["kind"] == "text":
            parts.append({"text": b["text"]})
        elif b["kind"] == "tool_call":
            parts.append({"functionCall": {"name": b["name"], "args": b["arguments"]}})
        elif b["kind"] == "tool_result":
            key = "result" if b["status"] == "ok" else "error"
            answer = {"name": b["name"], "response": {key: b["text"]}}
            if not b["call_id"].startswith("local_"):
                answer["id"] = b["call_id"]
            parts.append({"functionResponse": answer})
    return {"role": "model" if message.role == "assistant" else "user", "parts": parts}


def body(request):
    return {
        "systemInstruction": {"parts": [{"text": "\n".join(request.system)}]},
        "contents": [to_content(m) for m in request.messages],
        "tools": [{"functionDeclarations": [
            {"name": t["name"], "description": t["description"], "parametersJsonSchema": t["input_schema"]}
            for t in request.tools]}],
        "generationConfig": {"maxOutputTokens": request.max_output_tokens,
                             "thinkingConfig": {"thinkingLevel": "minimal"}},
    }


def parse(data, latency_ms=0, turn=0):
    candidate = (data.get("candidates") or [{}])[0]
    content = candidate.get("content") or {"role": "model", "parts": []}
    blocks = []
    for i, part in enumerate(content.get("parts", [])):
        if "functionCall" in part:
            call = part["functionCall"]
            blocks.append({"kind": "tool_call", "call_id": call.get("id") or f"local_{turn}_{i}",
                           "name": call.get("name"), "arguments": call.get("args") or {}})
        elif part.get("text") and not part.get("thought"):
            blocks.append({"kind": "text", "text": part["text"]})
    raw = candidate.get("finishReason") or (data.get("promptFeedback") or {}).get("blockReason") or "NONE"
    if raw == "MAX_TOKENS":
        stop = "max_tokens"
    elif raw in REFUSALS:
        stop = "refusal"
    elif raw == "STOP":
        stop = "tool_calls" if any(b["kind"] == "tool_call" for b in blocks) else "end"
    else:
        stop = "other"
    used = data.get("usageMetadata") or {}
    cached = used.get("cachedContentTokenCount", 0)
    usage = Usage(input_uncached=used.get("promptTokenCount", 0) - cached, cache_read=cached,
                  output=used.get("candidatesTokenCount", 0) + used.get("thoughtsTokenCount", 0))
    return LLMResponse(Message("assistant", blocks, native=content), stop, raw, usage,
                       model_requested=MODEL, model_served=data.get("modelVersion"),
                       request_id=data.get("responseId"), latency_ms=latency_ms)


def tls():
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


class GeminiLLM:
    def __init__(self, min_interval_s=5):
        self.key = os.environ.get("GEMINI_API_KEY")
        if not self.key:
            raise SystemExit("Set GEMINI_API_KEY first.")
        self.min_interval_s, self.last, self.turn, self.error = min_interval_s, 0.0, 0, None

    def complete(self, request):
        time.sleep(max(0.0, self.last + self.min_interval_s - time.monotonic()))   # free-tier rate limit
        self.last, self.turn = time.monotonic(), self.turn + 1
        http = urllib.request.Request(f"{BASE}/{MODEL}:generateContent", data=json.dumps(body(request)).encode(),
                                      headers={"Content-Type": "application/json", "x-goog-api-key": self.key})
        try:
            with urllib.request.urlopen(http, timeout=request.timeout_s, context=tls()) as response:
                data = json.load(response)
        except urllib.error.HTTPError as e:
            self.error = f"HTTP {e.code}: {e.read().decode(errors='replace')[:400]}"
            if e.code == 429:
                raise LLMError("throttled", True, "429", self.error) from None
            if e.code >= 500:
                raise LLMError("server_error", True, str(e.code), self.error) from None
            raise LLMError("request_invalid", False, str(e.code), self.error) from None
        except (urllib.error.URLError, TimeoutError) as e:
            self.error = f"network: {e}"
            raise LLMError("timeout", True, None, self.error) from None
        return parse(data, int((time.monotonic() - self.last) * 1000), self.turn)
