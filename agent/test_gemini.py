from gemini import body, parse, to_content
from llm import LLMRequest, Message

ANSWER = {"candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [
    {"functionCall": {"name": "ct_get_event", "args": {"event_id": "E1"}}, "thoughtSignature": "sig"}]}}],
    "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 7, "thoughtsTokenCount": 3}}


def test_tool_call_is_parsed_and_signature_is_resent():
    response = parse(ANSWER)
    call = response.message.blocks[0]
    assert (response.stop, call["name"], call["arguments"]) == ("tool_calls", "ct_get_event", {"event_id": "E1"})
    assert (response.usage.input_total, response.usage.output) == (50, 10)
    assert to_content(response.message)["parts"][0]["thoughtSignature"] == "sig"


def test_request_body():
    result = {"kind": "tool_result", "call_id": "local_1_0", "name": "n", "status": "error", "text": "x"}
    tools = [{"name": "n", "description": "d", "input_schema": {"type": "object"}}]
    sent = body(LLMRequest("haiku", ["s"], tools, [Message("user", [result])]))
    assert sent["contents"][0]["parts"][0] == {"functionResponse": {"name": "n", "response": {"error": "x"}}}
    assert sent["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"] == {"type": "object"}


def test_blocked_prompt_is_a_refusal():
    assert parse({"promptFeedback": {"blockReason": "SAFETY"}}).stop == "refusal"
