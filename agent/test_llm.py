import io
import json

import pytest
from botocore.exceptions import ClientError

from llm import BedrockLLM, FakeLLM, LLMError, LLMRequest, Message, reply


def request(*messages):
    return LLMRequest("haiku", ["You triage CloudTrail."], [{"name": "search", "description": "d",
                      "input_schema": {"type": "object"}}], list(messages))


ASK = Message("user", [{"kind": "text", "text": "triage this"}])


def test_fake_returns_script_in_order_then_fails_loudly():
    fake = FakeLLM([reply(("search", {"q": "x"})), reply(text="done")])
    first = fake.complete(request(ASK))
    assert first.stop == "tool_calls" and first.message.blocks[0]["name"] == "search"
    assert first.usage.input_total == 100
    assert fake.complete(request(ASK)).stop == "end"
    with pytest.raises(AssertionError):
        fake.complete(request(ASK))


def test_fake_raises_scripted_errors():
    with pytest.raises(LLMError) as error:
        FakeLLM([LLMError("throttled", True)]).complete(request(ASK))
    assert error.value.retryable


class Stub:
    def __init__(self, result):
        self.result, self.body = result, None

    def invoke_model(self, modelId, body):
        self.body = json.loads(body)
        if isinstance(self.result, Exception):
            raise self.result
        return {"body": io.BytesIO(json.dumps(self.result).encode()), "ResponseMetadata": {"RequestId": "r1"}}


def test_bedrock_maps_tool_call_and_replays_it_unchanged():
    content = [{"type": "tool_use", "id": "t1", "name": "search", "input": {"q": "x"}}]
    stub = Stub({"content": content, "stop_reason": "tool_use", "usage": {"input_tokens": 5, "output_tokens": 2}})
    backend = BedrockLLM(client=stub)
    out = backend.complete(request(ASK))
    assert (out.stop, out.usage.output, out.request_id) == ("tool_calls", 2, "r1")
    result = Message("user", [{"kind": "tool_result", "call_id": "t1", "name": "search", "status": "ok", "text": "E1"}])
    backend.complete(request(ASK, out.message, result))
    assert stub.body["messages"][1]["content"] == content
    assert stub.body["messages"][2]["content"][0]["tool_use_id"] == "t1"
    assert stub.body["tool_choice"] == {"type": "auto"}


def test_bedrock_throttle_is_retryable():
    error = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "InvokeModel")
    with pytest.raises(LLMError) as caught:
        BedrockLLM(client=Stub(error)).complete(request(ASK))
    assert (caught.value.error_class, caught.value.retryable) == ("throttled", True)