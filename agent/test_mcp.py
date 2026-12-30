import gzip
import json

import pytest

from mcp_client import McpTools
from mcp_server import MAX_CALLS


@pytest.fixture
def root(tmp_path):
    folder = tmp_path / "SC-01"
    (folder / "snapshot").mkdir(parents=True)
    event = {"eventID": "x1", "eventTime": "2026-12-28T07:30:30Z", "eventName": "StopLogging",
             "userIdentity": {"arn": "arn:aws:sts::111122223333:assumed-role/eng-01/s"}}
    with gzip.open(folder / "snapshot" / "0001.json.gz", "wt") as handle:
        json.dump({"Records": [event]}, handle)
    (folder / "manifest.json").write_text(json.dumps({"seed_event_ids": ["x1"]}))
    return tmp_path


def test_events_come_back_through_mcp(root):
    with McpTools("SC-01", root) as tools:
        assert [t["name"] for t in tools.list_tools()] == ["ct_search_events", "ct_get_event", "iam_get_principal"]
        assert tools.seed_events()[0]["event_id"] == "x1"
        out = tools.call("ct_search_events", {})
        assert out["structured"]["events"][0]["name"] == "StopLogging"
        who = tools.call("iam_get_principal", {"principal": "111122223333:assumed-role/eng-01"})
        assert who["structured"]["facts"]["is_known_automation"] is False


def test_server_refuses_bad_and_excess_calls(root):
    with McpTools("SC-01", root) as tools:
        assert tools.call("delete_trail", {})["error_code"] == "unknown_tool"
        assert tools.call("ct_load_seeds", {})["error_code"] == "unknown_tool"
        for _ in range(MAX_CALLS - 1):
            assert not tools.call("ct_search_events", {})["is_error"]
        assert tools.call("ct_search_events", {})["error_code"] == "call_limit"
