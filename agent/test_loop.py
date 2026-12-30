from llm import FakeLLM, LLMError, reply
from loop import investigate


SEED = {"event_id": "a1", "time": "2026-12-28T07:30:30Z", "name": "StopLogging",
        "actor": "arn:aws:sts::111122223333:assumed-role/eng-01/session", "read_only": False}


class Tools:
    def seed_events(self):
        return [SEED]

    def list_tools(self):
        return [{"name": "ct_search_events", "description": "d", "input_schema": {"type": "object"}}]

    def call(self, name, arguments):
        return {"is_error": False, "error_code": None, "structured": {"events": [SEED]}}


def report(event="E1"):
    return ("submit_report", {"verdict": "confirmed", "severity": "high", "confidence": "high",
                              "findings": [{"code": "logging_tampered", "events": [event]}], "summary": "s"})


SEARCH = ("ct_search_events", {})


def run(*script, **options):
    return investigate(FakeLLM(script), Tools(), sleep=lambda s: None, **options)


def test_search_then_report_is_complete():
    out = run(reply(SEARCH), reply(report()))
    assert (out["status"], out["report"]["verdict"], out["usage"]["llm_calls"]) == ("COMPLETE", "confirmed", 2)


def test_call_budget_forces_partial():
    out = run(*[reply(SEARCH)] * 6, reply(report()))
    assert (out["status"], out["reason"], out["needs_human"]) == ("PARTIAL", "calls", True)


def test_invented_event_gets_one_repair():
    assert run(reply(SEARCH), reply(report("E9")), reply(report()))["status"] == "COMPLETE"
    out = run(reply(SEARCH), reply(report("E9")), reply(report("E9")))
    assert (out["status"], out["reason"], out["report"]) == ("PARTIAL", "invalid_output", None)


def test_refusal_and_errors():
    assert run(reply(stop="refusal"))["reason"] == "model_refusal"
    assert run(LLMError("throttled", True), reply(SEARCH), reply(report()))["status"] == "COMPLETE"
    assert run(LLMError("access_denied"))["reason"] == "llm_unavailable"


def test_text_without_tool_call_gets_one_nudge():
    assert run(reply(text="hm"), reply(text="hm"))["reason"] == "invalid_output"


def test_slow_run_is_wrapped_up():
    ticks = iter([0, 0, 400, 400, 400])
    out = run(reply(SEARCH), reply(report()), clock=lambda: next(ticks))
    assert (out["status"], out["reason"]) == ("PARTIAL", "deadline")


def test_model_sees_refs_and_report_stores_real_ids():
    llm = FakeLLM([reply(SEARCH), reply(report())])
    out = investigate(llm, Tools())
    seen_by_model = str(llm.requests[-1][0].messages)
    assert "111122223333" not in seen_by_model and "'a1'" not in seen_by_model and '"a1"' not in seen_by_model
    assert out["report"]["findings"][0]["events"] == ["a1"]
