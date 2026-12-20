"""isEndpointAlertReadComplete for Windows Defender: file hashes in Defender for Endpoint alert evidence.

Read from GET /api/alerts?$expand=evidence after IS merges the @odata.nextLink pages into `value`. The key says only
that the read was whole; SHA-256 values from each alert's evidence go in alertSha256s and Token-Service matches them
against an advisory's published hashes. Synthetic data only. Fail closed: anything not a whole read is None."""
import importlib.util
from pathlib import Path

KEY = "isEndpointAlertReadComplete"
spec = importlib.util.spec_from_file_location("mde_alert_read", Path(__file__).with_name(KEY + ".py"))
MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MOD)

H1 = "C" * 64
H2 = "d" * 64


def alert(i, *hashes, evidence=True):
    a = {"id": "da" + str(i), "machineId": "m" + str(i % 2), "severity": "High"}
    if evidence:
        a["evidence"] = [{"entityType": "File", "sha1": "e" * 40, "sha256": h, "fileName": "x.dll"} for h in hashes]
    return a


def run(b):
    out = MOD.transform(b)
    return out["transformedResponse"], out["additionalInfo"]["dataCollection"]


def test_evidence_hashes_are_listed_lower_case_unique_and_sorted():
    r, dc = run({"value": [alert(1, H1, H2), alert(2, H1.lower()), alert(3), alert(4, None, "nope")]})
    assert r[KEY] is True and dc["status"] == "success"
    assert r["alertSha256s"] == ["c" * 64, "d" * 64]
    assert r["alertsRead"] == 4 and r["alertsWithHash"] == 2


def test_no_alerts_is_a_measured_empty_list():
    r, dc = run({"value": []})
    assert r[KEY] is True and r["alertSha256s"] == [] and dc["status"] == "success"


def test_an_alert_without_an_evidence_list_means_the_expand_was_not_applied():
    r, dc = run({"value": [alert(1, H1), alert(2, evidence=False)]})
    assert r[KEY] is None and "alertSha256s" not in r and dc["status"] == "error"


def test_partial_or_broken_reads_are_not_evaluated():
    cases = [{"value": [alert(1, H1)], "@odata.nextLink": "https://api.example.invalid/next"},
             {"value": [alert(1, H1)], "truncated": True}, {"value": "x"}, {"value": ["x"]},
             {"value": [{"id": "da9", "evidence": "nope"}]}, {"error": {"code": "Forbidden"}}, None, "not json"]
    for b in cases:
        r, dc = run(b)
        assert r[KEY] is None and "alertSha256s" not in r and dc["status"] == "error", b
    r, dc = run(cases[0])
    assert dc["errorCode"] == "partial_read"


def process(name, parent):
    return {"entityType": "Process", "fileName": name, "parentProcessFileName": parent, "sha256": None}


def test_process_evidence_is_listed_as_parent_child_chains():
    a1 = {"id": "da1", "evidence": [process("cmd.exe", "w3wp.exe"), process("WHOAMI.EXE", "W3WP.EXE")]}
    a2 = {"id": "da2", "evidence": [process("C:\\Windows\\System32\\certutil.exe", "w3wp.exe"), process("cmd.exe", None),
                                    {"entityType": "File", "fileName": "cmd.exe", "parentProcessFileName": "w3wp.exe"}]}
    r, dc = run({"value": [a1, a2]})
    assert r[KEY] is True and dc["status"] == "success"
    assert r["alertProcessChains"] == ["w3wp.exe>certutil.exe", "w3wp.exe>cmd.exe", "w3wp.exe>whoami.exe"]


def test_a_partial_read_lists_no_chains():
    a1 = {"id": "da1", "evidence": [process("cmd.exe", "w3wp.exe")]}
    r, _ = run({"value": [a1], "@odata.nextLink": "https://api.example.invalid/next"})
    assert r[KEY] is None and "alertProcessChains" not in r
    r, _ = run({"value": []})
    assert r[KEY] is True and r["alertProcessChains"] == []
