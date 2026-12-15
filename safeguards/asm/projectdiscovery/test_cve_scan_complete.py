"""isExternalCriticalCveScanComplete / isExternalHighCveScanComplete: the CVEs a nuclei scan matched, for advisories.

The key says only whether the scan was complete enough that "this CVE was not found" means something. The CVE ids
go in the supporting field detectedCveIds, and Token-Service matches them against each advisory's own CVE list, so
one transform serves every advisory. A CVE found on a partial scan is still listed: it is a real exposure.
"""
import importlib.util
import unittest
from pathlib import Path

from test_exploitable_keys import (CVE_NO_EPSS, DEFAULT_LOGIN, EMPTY_SCAN, ERROR_ENVELOPE, KEV_HIGH_FINDING, LOG4J,
                                   NOT_MATCHED, capped_scan, scan)

HERE = Path(__file__).parent
FILES = {"isexternalcriticalcvescancomplete": ("isExternalCriticalCveScanComplete", "critical"),
         "isexternalhighcvescancomplete": ("isExternalHighCveScanComplete", "high")}


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = {name: load(name) for name in FILES}


def out(name, payload):
    return MODULES[name].transform(payload)["transformedResponse"]


class CveList(unittest.TestCase):
    def test_a_complete_scan_lists_its_cves_upper_case_unique_and_sorted(self):
        for name, (key, _scope) in FILES.items():
            r = out(name, scan([LOG4J, KEV_HIGH_FINDING, CVE_NO_EPSS, LOG4J]))
            self.assertIs(r[key], True, name)
            self.assertEqual(r["detectedCveIds"], ["CVE-2021-26084", "CVE-2021-44228", "CVE-2026-0003"], name)

    def test_a_complete_scan_with_no_cve_finding_is_complete_with_an_empty_list(self):
        for name, (key, _scope) in FILES.items():
            r = out(name, scan([DEFAULT_LOGIN]))
            self.assertIs(r[key], True, name)
            self.assertEqual(r["detectedCveIds"], [], name)

    def test_a_not_matched_event_is_not_a_finding(self):
        for name, (key, _scope) in FILES.items():
            self.assertEqual(out(name, scan([NOT_MATCHED]))["detectedCveIds"], [], name)

    def test_a_capped_scan_is_not_complete_but_still_lists_what_it_found(self):
        for name, (key, _scope) in FILES.items():
            r = out(name, capped_scan(findings=[LOG4J], total=1))
            self.assertIsNone(r[key], name)
            self.assertEqual(r["detectedCveIds"], ["CVE-2021-44228"], name)
            r = out(name, capped_scan())
            self.assertIsNone(r[key], name)
            self.assertEqual(r["detectedCveIds"], [], name)

    def test_a_failed_scan_lists_nothing_and_is_not_evaluated(self):
        for name, (key, _scope) in FILES.items():
            for body in (EMPTY_SCAN, ERROR_ENVELOPE, {"not": "a scan"}, "not json"):
                result = MODULES[name].transform(body)
                self.assertIsNone(result["transformedResponse"][key], (name, body))
                self.assertNotIn("detectedCveIds", result["transformedResponse"], (name, body))
                self.assertEqual(result["additionalInfo"]["dataCollection"]["status"], "error", (name, body))

    def test_each_file_names_its_own_key_and_scope(self):
        for name, (key, scope) in FILES.items():
            self.assertEqual(MODULES[name].CRITERIA_KEY, key)
            self.assertEqual(MODULES[name].SCAN_SCOPE, scope)
            self.assertEqual(out(name, scan([LOG4J]))["severityScope"], scope)


if __name__ == "__main__":
    unittest.main()
