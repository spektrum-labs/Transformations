"""isEndpointCveReadComplete for SentinelOne: the CVEs open on SentinelOne-managed endpoints, for threat advisories.

Read from GET /web/api/v2.1/application-management/risks (severities CRITICAL and HIGH, cursor pages merged by IS
into data, SentinelOne's pagination block with totalItems). The key says only that the read was whole; the CVE ids go
in openCveIds and Token-Service matches them against each advisory's own CVEs. Synthetic data only. Fail closed: a
partial or unreadable read is None with no list."""
import importlib.util
from pathlib import Path

KEY = "isEndpointCveReadComplete"
spec = importlib.util.spec_from_file_location("s1_cve_read", Path(__file__).with_name(KEY + ".py"))
MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MOD)


def risk(endpoint, cve, severity="CRITICAL"):
    return {"id": endpoint + ":" + cve, "cveId": cve, "endpointId": endpoint, "endpointName": "host-" + endpoint,
            "severity": severity, "applicationName": "Example App"}


def response(risks, total=None, cursor=None, truncated=None):
    pagination = {"totalItems": len(risks) if total is None else total, "nextCursor": cursor}
    if truncated is not None:
        pagination["truncated"] = truncated
    return {"result": {"data": risks, "pagination": pagination, "apiResponse": {"data": risks, "pagination": pagination}}}


def run(b):
    out = MOD.transform(b)
    return out["transformedResponse"], out["additionalInfo"]["dataCollection"]


def test_cves_are_listed_upper_case_unique_and_sorted():
    r, dc = run(response([risk("e1", "cve-2026-142748"), risk("e2", "CVE-2026-142748"), risk("e1", "CVE-2021-44228", "HIGH")]))
    assert r[KEY] is True and dc["status"] == "success"
    assert r["openCveIds"] == ["CVE-2021-44228", "CVE-2026-142748"]
    assert r["hostsWithOpenCve"] == 2


def test_no_risks_is_a_measured_empty_list():
    r, dc = run(response([], total=0))
    assert r[KEY] is True and r["openCveIds"] == [] and dc["status"] == "success"


def test_the_token_service_envelope_is_read_too():
    r, _ = run({"data": response([risk("e1", "CVE-2026-142748")]), "validation": {"status": "success", "errors": [], "warnings": []}})
    assert r[KEY] is True and r["openCveIds"] == ["CVE-2026-142748"]


def test_partial_or_broken_reads_are_not_evaluated():
    bad = risk("e1", "CVE-2026-0001")
    del bad["cveId"]
    no_endpoint = risk("e1", "CVE-2026-0001")
    del no_endpoint["endpointId"]
    cases = [response([risk("e1", "CVE-2026-0001")], total=5), response([risk("e1", "CVE-2026-0001")], cursor="abc"),
             response([risk("e1", "CVE-2026-0001")], truncated=True), response([bad]), response([no_endpoint]),
             response(["x"]), {"result": {"data": []}}, {"errors": [{"code": 4030010, "title": "Forbidden"}]},
             None, "", "{not json"]
    for b in cases:
        r, dc = run(b)
        assert r[KEY] is None and "openCveIds" not in r and dc["status"] == "error", b
