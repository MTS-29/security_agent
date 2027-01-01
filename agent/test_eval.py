import json

import run_eval


def row(sid, kind, verdict, passed, status="COMPLETE"):
    return {"scenario": sid, "kind": kind, "verdict": verdict, "passed": passed, "status": status,
            "reason": None, "input_tokens": 1000, "output_tokens": 100}


def test_summary_counts_the_failures_that_matter():
    s = run_eval.summarize([row("SC-01", "attack", "confirmed", True), row("SC-01", "attack", "benign", False),
                            row("BN-02", "benign", "confirmed", False),
                            row("BN-05", "benign", "matches_known_automation", True),
                            row("SC-07", "attack", None, False, "PARTIAL")])
    assert s["passed_every_run"] == ["BN-05"]
    assert (s["passed_runs"], s["harmless_called_confirmed"], s["attacks_cleared"], s["incomplete_runs"]) == (2, 1, 1, 1)
    assert s["usd_per_alert"]["haiku-4.5"] == 0.0015


def test_runs_each_scenario_and_saves_numbers_only(tmp_path, monkeypatch):
    folder = tmp_path / "scenarios" / "SC-01"
    folder.mkdir(parents=True)
    (folder / "scenario.yaml").write_text(json.dumps({"expected": {"class": "attack"}}))
    monkeypatch.setattr(run_eval, "one_run", lambda sid, llm, expected, engine: row(sid, "attack", "confirmed", True))
    run_eval.main(["--runs", "2"], root=tmp_path, llm=object())
    saved = json.loads(next((tmp_path / "results" / "runs").glob("*.json")).read_text())
    assert saved["summary"]["cases"]["SC-01"]["passed"] == 2 and len(saved["runs"]) == 2
