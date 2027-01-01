"""Replay tools TL-01 (search) and TL-02 (event detail), design/05, behind a ToolClient (design/04 12.2).

Reads a scenario snapshot and manifest. Never reads scenario.yaml: that is the answer key.
No free text from the logs is returned (user agents become a class, error messages are left out).
Simplified for now: scope is seed_actor or account, no entity objects, no eventID conflict flag.
"""
import json
from datetime import timedelta
from pathlib import Path

from ledger import KNOWN_AUTOMATION, identity_of
from snapshot import OUT, load, when

LIMIT = 500
MAX_WINDOW = timedelta(hours=24)
# Only these request fields are ever shown (TY-07: an allow-list, not the raw object).
SHOWN = {
    "CreateUser": ["userName"],
    "AttachUserPolicy": ["userName", "policyArn"],
    "CreateAccessKey": ["userName"],
    "UpdateAccessKey": ["userName", "status"],
    "DeleteAccessKey": ["userName"],
    "StopLogging": ["name"],
    "PutEventSelectors": ["trailName", "eventSelectors"],
    "ModifySnapshotAttribute": ["snapshotId", "attributeType", "createVolumePermission"],
    "PutBucketPolicy": ["bucketName", "bucketPolicy"],
    "UpdateAssumeRolePolicy": ["roleName", "policyDocument"],
}


def claimed_client(agent):
    agent = (agent or "").lower()
    for needle, label in (("terraform", "terraform"), ("boto3", "boto3"), ("aws-cli", "cli"),
                          ("mozilla", "console")):
        if needle in agent:
            return label
    return "aws_service" if agent.endswith(".amazonaws.com") else "other"


def summary(e):
    who = e.get("userIdentity") or {}
    return {"event_id": e["eventID"], "time": e["eventTime"], "name": e["eventName"],
            "source": e.get("eventSource"), "region": e.get("awsRegion"), "actor": who.get("arn") or who.get("type"),
            "read_only": e.get("readOnly"), "error_code": e.get("errorCode"),
            "claimed_client": claimed_client(e.get("userAgent"))}


class ReplayTools:
    def __init__(self, scenario, root=OUT):
        self.records = load(scenario, root)
        manifest = json.loads((Path(root) / scenario / "manifest.json").read_text())
        self.by_id = {e["eventID"]: e for e in self.records}
        self.seeds = [self.by_id[i] for i in manifest["seed_event_ids"] if i in self.by_id]
        if not self.seeds:
            raise ValueError(f"{scenario}: no seed events in the snapshot")
        self.seeds.sort(key=lambda e: e["eventTime"])

    def seed_events(self):
        return [summary(e) for e in self.seeds]

    def list_tools(self):
        return [
            {"name": "ct_search_events", "description": "List CloudTrail events in a window around the first seed.",
             "input_schema": {"type": "object", "additionalProperties": False, "properties": {
                 "scope": {"type": "string", "enum": ["seed_actor", "account"]},
                 "start_offset_s": {"type": "integer"}, "end_offset_s": {"type": "integer"},
                 "event_names": {"type": "array", "items": {"type": "string"}, "maxItems": 5},
                 "cursor": {"type": "integer"}}}},
            {"name": "ct_get_event", "description": "Show the details of one event.",
             "input_schema": {"type": "object", "additionalProperties": False, "required": ["event_id"],
                              "properties": {"event_id": {"type": "string", "description": "An event ref such as E3."}}}},
            {"name": "iam_get_principal",
             "description": "Who is this actor: is it a known automation role, and what did it change?",
             "input_schema": {"type": "object", "additionalProperties": False, "required": ["principal"],
                              "properties": {"principal": {"type": "string",
                                                           "description": "An entity ref such as N1."}}}},
        ]

    def get_principal(self, principal):
        mine = [e for e in self.records
                if summary(e)["actor"] and identity_of(summary(e)["actor"]) == principal]
        if not mine:
            raise KeyError(principal)
        writes = {}
        for e in mine:
            if e.get("readOnly") is False:
                writes[e["eventName"]] = writes.get(e["eventName"], 0) + 1
        return {"events": [], "facts": {"is_known_automation": principal in KNOWN_AUTOMATION,
                                        "events_in_snapshot": len(mine), "writes_by_name": writes}}

    def call(self, name, arguments):
        handler = {"ct_search_events": self.search, "ct_get_event": self.get_event,
                   "iam_get_principal": self.get_principal}.get(name)
        if handler is None:
            return {"is_error": True, "error_code": "unknown_tool", "structured": None}
        try:
            return {"is_error": False, "error_code": None, "structured": handler(**arguments)}
        except (TypeError, ValueError, KeyError) as e:
            code = "not_found" if isinstance(e, KeyError) else "bad_arguments"
            return {"is_error": True, "error_code": code, "structured": None}

    def search(self, scope="seed_actor", start_offset_s=-3600, end_offset_s=3600, event_names=(), cursor=0):
        if scope not in ("seed_actor", "account") or end_offset_s <= start_offset_s or cursor < 0:
            raise ValueError("bad arguments")
        anchor = when(self.seeds[0]["eventTime"])
        start = anchor + timedelta(seconds=start_offset_s)
        end = anchor + timedelta(seconds=end_offset_s)
        clamped = end - start > MAX_WINDOW
        if clamped:
            start = end - MAX_WINDOW
        actors = {summary(e)["actor"] for e in self.seeds}
        inside = [e for e in self.records if start <= when(e["eventTime"]) <= end]
        rows = [e for e in inside
                if (scope == "account" or summary(e)["actor"] in actors)
                and (not event_names or e["eventName"] in event_names)]
        page = rows[cursor:cursor + LIMIT]
        counts = {}
        for e in inside:
            counts[e["eventName"]] = counts.get(e["eventName"], 0) + 1
        more = cursor + LIMIT < len(rows)
        return {"events": [summary(e) for e in page], "facts": {"counts_in_window": counts},
                "rows_total": len(rows), "truncated": more, "next_cursor": cursor + LIMIT if more else None,
                "window_applied": [start.isoformat(), end.isoformat()], "window_clamped": clamped,
                "complete_through": self.records[-1]["eventTime"]}

    def get_event(self, event_id):
        e = self.by_id[event_id]
        request = e.get("requestParameters") or {}
        shown = {k: request[k] for k in SHOWN.get(e["eventName"], []) if k in request}
        hidden = len(request) - len(shown)
        if e["eventName"] in ("UpdateAccessKey", "DeleteAccessKey") and request.get("accessKeyId"):
            # Which key was touched: one made during the logged period, or one that existed before.
            made = {((r.get("responseElements") or {}).get("accessKey") or {}).get("accessKeyId")
                    for r in self.records if r["eventName"] == "CreateAccessKey"}
            shown["key_created_in_window"] = request["accessKeyId"] in made
        return {"events": [summary(e)], "facts": {"request": shown, "hidden_request_keys": hidden}}

    def close(self):
        pass
