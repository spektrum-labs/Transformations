"""isEndpointAlertReadComplete: the file hashes in CrowdStrike endpoint alerts, for threat advisories' hash checks.

Read from POST /alerts/combined/alerts/v1 (filter product:'epp') after IS merges the cursor pages into `resources`.
The key says only that the read was whole; the SHA-256 values go in alertSha256s and Token-Service matches them
against each advisory's published hashes. Synthetic data only. Fail closed: anything not a whole read is None."""
import importlib.util
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
KEY = "isEndpointAlertReadComplete"
spec = importlib.util.spec_from_file_location("cs_endpoint_alert", HERE / (KEY + ".py"))
MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MOD)

H1 = "A" * 64
H2 = "b" * 64


def alert(i, sha256=None, **extra):
    a = {"composite_id": "cid:ind:" + str(i), "id": "ind:" + str(i), "product": "epp", "device": {"device_id": "d" + str(i % 3)}}
    if sha256 is not None:
        a["sha256"] = sha256
    a.update(extra)
    return a


def body(alerts, total=None, **meta):
    m = {"pagination": {"total": len(alerts) if total is None else total}}
    m.update(meta)
    return {"resources": alerts, "meta": m, "errors": []}


def run(b):
    out = MOD.transform(b)
    return out["transformedResponse"], out["additionalInfo"]["dataCollection"]


def test_hashes_are_listed_lower_case_unique_and_sorted():
    r, dc = run(body([alert(1, H1), alert(2, H2), alert(3, H1.lower()), alert(4)]))
    assert r[KEY] is True and dc["status"] == "success"
    assert r["alertSha256s"] == ["a" * 64, "b" * 64]
    assert r["alertsRead"] == 4 and r["alertsWithHash"] == 3


def test_a_value_that_is_not_a_sha256_is_ignored():
    r, _ = run(body([alert(1, "N/A"), alert(2, "abc"), alert(3, "g" * 64), alert(4, "")]))
    assert r[KEY] is True and r["alertSha256s"] == []


def test_no_alerts_is_a_measured_empty_list():
    r, dc = run(body([], total=0))
    assert r[KEY] is True and r["alertSha256s"] == [] and dc["status"] == "success"


def test_partial_or_broken_reads_are_not_evaluated():
    cases = [body([alert(1, H1)], total=5), body([alert(1, H1), alert(1, H1)]), {"resources": [alert(1, H1)]},
             {"meta": {"pagination": {"total": 0}}}, body([alert(1, H1)], truncated=True), body(["x"]),
             body([{"sha256": H1}]), {"errors": [{"code": 500, "message": "boom"}]}, None, "not json"]
    for b in cases:
        r, dc = run(b)
        assert r[KEY] is None and "alertSha256s" not in r and dc["status"] == "error", b


def test_a_missing_alerts_scope_is_named():
    b = {"resources": [], "errors": [{"code": 403, "message": "access denied, scope not permitted"}], "meta": {}}
    r, dc = run(b)
    assert r[KEY] is None and dc["errorCode"] == "scope_not_granted" and dc["requiredScope"] == "Alerts: Read"


def test_parent_and_process_names_are_listed_as_chains():
    a1 = alert(1, H1, filename="CMD.EXE", parent_details={"filename": "w3wp.exe"})
    a2 = alert(2, filename="certutil.exe", parent_details={"filename": "C:\\Windows\\System32\\inetsrv\\w3wp.exe"})
    a3 = alert(3, filename="cmd.exe", parent_details={"filename": "W3WP.exe"})
    a4 = alert(4, filename="cmd.exe")
    a5 = alert(5, filename="", parent_details={"filename": "w3wp.exe"})
    a6 = alert(6, filename="cmd.exe", parent_details="w3wp.exe")
    r, dc = run(body([a1, a2, a3, a4, a5, a6]))
    assert r[KEY] is True and dc["status"] == "success"
    assert r["alertProcessChains"] == ["w3wp.exe>certutil.exe", "w3wp.exe>cmd.exe"]


def test_no_chains_is_a_measured_empty_list_and_a_broken_read_lists_none():
    r, _ = run(body([alert(1, H1)]))
    assert r[KEY] is True and r["alertProcessChains"] == []
    r, _ = run(body([alert(1, filename="cmd.exe", parent_details={"filename": "w3wp.exe"})], total=3))
    assert r[KEY] is None and "alertProcessChains" not in r
