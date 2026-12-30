from snapshot import is_lab_change


def event(user, read_only, **extra):
    return {"userIdentity": {"sessionContext": {"sessionIssuer": {"userName": user}}},
            "readOnly": read_only, **extra}


def test_only_operator_writes_are_removed():
    assert is_lab_change(event("AccountFullAccessRole", False))
    assert not is_lab_change(event("AccountFullAccessRole", True))
    assert not is_lab_change(event("eng-01", False))
    assume = event("AccountFullAccessRole", False, requestParameters={"roleArn": "arn:aws:iam::1:role/eng-01"})
    assert not is_lab_change(assume)
