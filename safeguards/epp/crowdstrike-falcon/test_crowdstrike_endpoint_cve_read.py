"""isEndpointCveReadComplete: the CVEs open on CrowdStrike-managed endpoints, from the Spotlight read, for advisories.

The key says only that the Spotlight read was whole; the open CVE ids go in the supporting field openCveIds and
Token-Service matches them against each advisory's own CVEs. Same synthetic Spotlight shape as
test_crowdstrike_spotlight_numbers.py. Fail closed: anything that is not a whole read is None with no list."""
import importlib.util
import pathlib

from test_crowdstrike_spotlight_numbers import body, rec

HERE = pathlib.Path(__file__).resolve().parent
KEY = "isEndpointCveReadComplete"
spec = importlib.util.spec_from_file_location("cs_endpoint_cve", HERE / (KEY + ".py"))
MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MOD)


def run(b):
    out = MOD.transform(b)
    return out["transformedResponse"], out["additionalInfo"]["dataCollection"]


def test_open_and_reopened_cves_are_listed_upper_case_unique_and_sorted():
    b = body([rec("CRITICAL", 1, cve="cve-2026-142748"), rec("CRITICAL", 1, aid="h2", cve="CVE-2026-142748"),
              rec("HIGH", 3, status="reopen", cve="CVE-2021-44228"), rec("HIGH", 3, status="closed", cve="CVE-2020-0001")])
    r, dc = run(b)
    assert r[KEY] is True and dc["status"] == "success"
    assert r["openCveIds"] == ["CVE-2021-44228", "CVE-2026-142748"]
    assert r["hostsWithOpenCve"] == 2


def test_a_measured_empty_read_is_complete_with_an_empty_list():
    r, dc = run(body([], total=0))
    assert r[KEY] is True and r["openCveIds"] == [] and dc["status"] == "success"


def test_a_record_without_a_cve_id_makes_the_read_unreadable():
    bad = rec("CRITICAL", 1)
    del bad["cve"]["id"]
    r, dc = run(body([bad]))
    assert r[KEY] is None and "openCveIds" not in r and dc["status"] == "error"


def test_anything_but_a_whole_read_is_not_evaluated_with_no_list():
    partial = body([rec("CRITICAL", 1)], total=2)
    truncated = body([rec("CRITICAL", 1)], extra={"truncated": True})
    refused = {"errors": [{"code": 403, "message": "access denied, scope not permitted"}], "resources": []}
    for b in (None, {}, [], partial, truncated, refused, "not json"):
        r, dc = run(b)
        assert r[KEY] is None and "openCveIds" not in r and dc["status"] == "error", b


def test_a_refused_scope_says_so():
    r, dc = run({"errors": [{"code": 403, "message": "access denied, scope not permitted"}], "resources": []})
    assert dc.get("errorCode") == "scope_not_granted"
