"""isEndpointCveReadComplete for Windows Defender: the CVEs open on Defender-managed devices, for threat advisories.

Read from the Defender Vulnerability Management export (getSoftwareVulnerabilitiesByMachine) after IS merges the
@odata.nextLink pages into `value`. Unlike the count keys, every severity is listed (an advisory CVE may be rated
anything), and an unrated record is still listed by its cveId. The key says only that the read was whole; the
open CVE ids go in openCveIds. Fail closed: anything that is not a whole read is None with no list."""
import importlib.util
from pathlib import Path

from test_microsoft_endpoint_vulnerabilities import rec

KEY = "isEndpointCveReadComplete"
spec = importlib.util.spec_from_file_location("mde_cve_read", Path(__file__).with_name(KEY + ".py"))
MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MOD)


def run(b):
    out = MOD.transform(b)
    return out["transformedResponse"], out["additionalInfo"]["dataCollection"]


def test_open_cves_of_every_severity_are_listed_upper_case_unique_sorted():
    b = {"value": [rec("dev-1", "cve-2026-142748", "Critical", 1), rec("dev-2", "CVE-2026-142748", "Critical", 2),
                   rec("dev-1", "CVE-2024-0001", "Low", 40), rec("dev-3", "CVE-2023-0002", "None", 5)]}
    r, dc = run(b)
    assert r[KEY] is True and dc["status"] == "success"
    assert r["openCveIds"] == ["CVE-2023-0002", "CVE-2024-0001", "CVE-2026-142748"]
    assert r["hostsWithOpenCve"] == 3


def test_fixed_records_are_not_listed():
    fixed = rec("dev-1", "CVE-2020-0001", "High", 3)
    fixed["status"] = "Fixed"
    r, _ = run({"value": [fixed, rec("dev-2", "CVE-2021-44228", "High", 3)]})
    assert r["openCveIds"] == ["CVE-2021-44228"] and r["hostsWithOpenCve"] == 1


def test_a_record_without_cve_or_device_makes_the_read_unreadable():
    for field in ("cveId", "deviceId"):
        bad = rec("dev-1", "CVE-2026-142748", "Critical", 1)
        del bad[field]
        r, dc = run({"value": [bad]})
        assert r[KEY] is None and "openCveIds" not in r and dc["status"] == "error", field


def test_anything_but_a_whole_read_is_not_evaluated_with_no_list():
    one = [rec("dev-1", "CVE-2026-142748", "Critical", 1)]
    cases = [None, {}, [], "not json", {"value": []}, {"value": "x"},
             {"value": one, "@odata.nextLink": "https://next"}, {"value": one, "paginationTruncated": True},
             {"error": {"code": "Forbidden", "message": "No Tvm license"}, "value": one}]
    for b in cases:
        r, dc = run(b)
        assert r[KEY] is None and "openCveIds" not in r and dc["status"] == "error", b


def test_a_partial_read_says_partial_read():
    _, dc = run({"value": [rec("dev-1", "CVE-2026-142748", "Critical", 1)], "@odata.nextLink": "https://next"})
    assert dc.get("errorCode") == "partial_read"
