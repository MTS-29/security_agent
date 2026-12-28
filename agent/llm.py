"""llm-runtime (design/04-harness-spec.md, section 10): one interface, a fake and a Bedrock back-end.

The harness only ever calls backend.complete(request). Not built yet: prompt caching, price table.
"""
import json
import time
from dataclasses import dataclass, field

MODEL_IDS = {"haiku": "global.anthropic.claude-haiku-4-5-20251001-v1:0"}
STOPS = {"tool_use": "tool_calls", "end_turn": "end", "max_tokens": "max_tokens",
         "refusal": "refusal", "model_context_window_exceeded": "context_overflow"}
# Bedrock error code -> (our class, worth retrying). RTY-01.
ERRORS = {
    "ThrottlingException": ("throttled", True),
    "ModelNotReadyException": ("throttled", True),
    "ModelTimeoutException": ("timeout", True),
    "InternalServerException": ("server_error", True),
    "ServiceUnavailableException": ("server_error", True),
    "ModelErrorException": ("model_error", False),
    "ValidationException": ("request_invalid", False),
    "AccessDeniedException": ("access_denied", False),
    "ResourceNotFoundException": ("not_found", False),
}


@dataclass
class Message:
    role: str                      # "user" or "assistant"
    blocks: list                   # dicts with a "kind": text, tool_call, tool_result, opaque
    native: list | None = None     # provider content, re-sent unchanged (CTX-02)


@dataclass
class LLMRequest:
    model_key: str
    system: list                   # list of strings
    tools: list                    # dicts: name, description, input_schema
    messages: list
    max_output_tokens: int = 1000
    tool_mode: str = "auto"
    timeout_s: float = 60


@dataclass
class Usage:
    input_uncached: int = 0
    cache_read: int = 0
    cache_write: int = 0
    output: int = 0

    @property
    def input_total(self):
        return self.input_uncached + self.cache_read + self.cache_write


@dataclass
class LLMResponse:
    message: Message
    stop: str
    stop_raw: str
    usage: Usage = field(default_factory=Usage)
    model_requested: str = "fake"
    model_served: str | None = None
    request_id: str | None = None
    latency_ms: int = 0


class LLMError(Exception):
    def __init__(self, error_class, retryable=False, provider_code=None, detail=""):
        super().__init__(f"{error_class}: {detail}")
        self.error_class, self.retryable, self.provider_code = error_class, retryable, provider_code


def estimate(text):
    """Rough token count, the same for every back-end."""
    return (len(text) + 3) // 4


class FakeLLM:
    """Returns scripted responses or errors in order. No network."""

    def __init__(self, script):
        self.script, self.requests = list(script), []

    def complete(self, request):
        self.requests.append((request, len(request.messages)))
        if not self.script:
            raise AssertionError("fake script ran out: the harness made one call too many")
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def reply(*calls, text="", stop=None):
    """Script helper: reply(("search", {...})) or reply(text="done")."""
    blocks = [{"kind": "text", "text": text}] if text else []
    blocks += [{"kind": "tool_call", "call_id": f"call_{i}", "name": n, "arguments": a}
               for i, (n, a) in enumerate(calls, 1)]
    stop = stop or ("tool_calls" if calls else "end")
    return LLMResponse(Message("assistant", blocks), stop, stop, Usage(input_uncached=100, output=20))


def to_wire(message):
    if message.role == "assistant" and message.native is not None:
        return {"role": "assistant", "content": message.native}
    content = []
    # Tool results must come first in a user message.
    for b in sorted(message.blocks, key=lambda b: b["kind"] != "tool_result"):
        if b["kind"] == "text":
            content.append({"type": "text", "text": b["text"]})
        elif b["kind"] == "tool_call":
            content.append({"type": "tool_use", "id": b["call_id"], "name": b["name"], "input": b["arguments"]})
        elif b["kind"] == "tool_result":
            content.append({"type": "tool_result", "tool_use_id": b["call_id"], "content": b["text"],
                            "is_error": b["status"] == "error"})
    return {"role": message.role, "content": content}


def from_wire(block):
    if block["type"] == "text":
        return {"kind": "text", "text": block["text"]}
    if block["type"] == "tool_use":
        return {"kind": "tool_call", "call_id": block["id"], "name": block["name"], "arguments": block["input"]}
    return {"kind": "opaque", "provider": "bedrock", "type": block["type"]}


class BedrockLLM:
    """InvokeModel with the Anthropic Messages body (HS-03). One attempt, no retries (HS-13)."""

    def __init__(self, client=None, region="ap-south-1"):
        if client is None:
            import boto3
            from botocore.config import Config
            client = boto3.client("bedrock-runtime", region_name=region, config=Config(
                connect_timeout=5, read_timeout=60, retries={"total_max_attempts": 1}))
        self.client = client

    def complete(self, request):
        from botocore.exceptions import BotoCoreError, ClientError, ReadTimeoutError
        model = MODEL_IDS[request.model_key]
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": request.max_output_tokens,
            "system": [{"type": "text", "text": t} for t in request.system],
            "messages": [to_wire(m) for m in request.messages],
        }
        if request.tools:
            body["tools"] = request.tools
            body["tool_choice"] = {"type": {"required": "any"}.get(request.tool_mode, request.tool_mode)}
        start = time.monotonic()
        try:
            response = self.client.invoke_model(modelId=model, body=json.dumps(body))
            data = json.loads(response["body"].read())
        except ClientError as e:
            code = e.response["Error"]["Code"]
            error_class, retryable = ERRORS.get(code, ("server_error", False))
            raise LLMError(error_class, retryable, code, e.response["Error"].get("Message", "")) from e
        except ReadTimeoutError as e:
            raise LLMError("timeout", True, detail=str(e)) from e
        except BotoCoreError as e:
            raise LLMError("connection", True, detail=str(e)) from e
        usage = data.get("usage", {})
        raw = data.get("stop_reason") or ""
        return LLMResponse(
            Message("assistant", [from_wire(b) for b in data["content"]], native=data["content"]),
            STOPS.get(raw, "other"), raw,
            Usage(usage.get("input_tokens", 0), usage.get("cache_read_input_tokens", 0),
                  usage.get("cache_creation_input_tokens", 0), usage.get("output_tokens", 0)),
            model, data.get("model"), response.get("ResponseMetadata", {}).get("RequestId"),
            int((time.monotonic() - start) * 1000))