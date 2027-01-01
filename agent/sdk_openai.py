"""The same investigation built on the OpenAI Agents SDK, for comparison with loop.py.

Same prompt, tools (over MCP), evidence ledger and report checks. The model is Gemini through its
OpenAI-compatible endpoint. Needs: pip install -r requirements-compare.txt

What the SDK does here: the loop, tool dispatch, turn limit, token counting.
Not carried over from loop.py: token and time budgets, the per-step tool cap, the forced wrap-up.
"""
import asyncio
import json
import os

from agents import (Agent, FunctionTool, ModelSettings, OpenAIChatCompletionsModel, RunHooks, Runner,
                    ToolsToFinalOutputResult, set_tracing_disabled)
from agents.exceptions import MaxTurnsExceeded
from openai import AsyncOpenAI
from openai.types.shared import Reasoning

from gemini import MODEL
from ledger import Ledger
from loop import MAX_CALLS, SUBMIT, SYSTEM, hint, real_args

BASE = "https://generativelanguage.googleapis.com/v1beta/openai/"
set_tracing_disabled(True)                     # the SDK otherwise uploads traces to OpenAI


def client(base_url=BASE, min_interval_s=5):
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        raise SystemExit("Set GEMINI_API_KEY first.")
    return {"base_url": base_url, "api_key": key, "min_interval_s": min_interval_s}


class Pace(RunHooks):
    """Free-tier rate limit: wait between model calls."""

    def __init__(self, seconds):
        self.seconds = seconds

    async def on_llm_start(self, context, agent, system_prompt, input_items):
        await asyncio.sleep(self.seconds)


async def _run(config, tools, task):
    ledger = Ledger()
    seeds = ledger.add_seeds(tools.seed_events())
    state = {"report": None, "status": None, "reason": None, "rejected": 0}

    def submit(arguments):
        errors = ledger.check(arguments)
        if not errors:
            state.update(status="COMPLETE", report=ledger.resolve(arguments))
            return "accepted"
        state["rejected"] += 1
        if state["rejected"] > 1:                          # one repair, as in loop.py
            state.update(status="PARTIAL", reason="invalid_output", report=ledger.salvage(arguments))
        return "error: " + hint(errors, arguments)

    def call(name, arguments):
        out = tools.call(name, real_args(arguments, ledger))
        if out["is_error"]:
            return "error: " + out["error_code"]
        return json.dumps(ledger.render(out["structured"], arguments.get("cursor", 0)))

    def wrap(spec):
        async def invoke(context, raw):
            try:
                arguments = json.loads(raw or "{}")
                if not isinstance(arguments, dict):
                    raise ValueError
            except ValueError:
                return "error: bad_arguments"
            return submit(arguments) if spec["name"] == "submit_report" else call(spec["name"], arguments)

        return FunctionTool(name=spec["name"], description=spec["description"],
                            params_json_schema=spec["input_schema"], on_invoke_tool=invoke,
                            strict_json_schema=False)

    def done(context, results):
        return ToolsToFinalOutputResult(is_final_output=state["status"] is not None, final_output="done")

    openai = AsyncOpenAI(base_url=config["base_url"], api_key=config["api_key"], max_retries=4, timeout=60)
    agent = Agent(name="triage", instructions=SYSTEM,
                  model=OpenAIChatCompletionsModel(model=MODEL, openai_client=openai),
                  model_settings=ModelSettings(max_tokens=1_500, reasoning=Reasoning(effort="minimal")),
                  tools=[wrap(t) for t in [*tools.list_tools(), SUBMIT]], tool_use_behavior=done)
    usage = {"llm_calls": 0, "input_tokens": 0, "output_tokens": 0}
    try:
        result = await Runner.run(agent, f"{task}\nSeed events: {json.dumps(seeds['events'])}",
                                  max_turns=MAX_CALLS, hooks=Pace(config["min_interval_s"]))
        spent = result.context_wrapper.usage
    except MaxTurnsExceeded as error:
        state.update(status="PARTIAL", reason="calls")
        spent = error.run_data.context_wrapper.usage
    except Exception as error:                             # API or network failure
        print(f"      SDK error: {type(error).__name__}: {str(error)[:300]}")
        state.update(status="PARTIAL", reason="llm_unavailable")
        spent = None
    finally:
        await openai.close()
    if spent:
        usage = {"llm_calls": spent.requests, "input_tokens": spent.input_tokens,
                 "output_tokens": spent.output_tokens}
    if state["status"] is None:                            # the model answered in text only
        state.update(status="PARTIAL", reason="invalid_output")
    return {"status": state["status"], "reason": state["reason"], "report": state["report"], "usage": usage}


def investigate(config, tools, task="Investigate the seed activity."):
    return asyncio.run(_run(config, tools, task))
