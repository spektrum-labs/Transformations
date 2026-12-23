"""isExternalAdvisoryExposureScanComplete: the hosts Spektrum's own advisory templates matched.

The advisory scan runs only Spektrum's exposure fingerprints (template ids starting "spektrum-"), which place a host in
an advisory's affected population without proving the flaw. The key says only whether the scan was complete; the hosts
go in supporting fields that Token-Service shows beside the advisory, never as a verdict on their own.
"""
import importlib.util
import unittest
from pathlib import Path

from test_exploitable_keys import EMPTY_SCAN, ERROR_ENVELOPE, LOG4J, NOT_MATCHED, capped_scan, finding, scan

HERE = Path(__file__).parent
NAME = "isexternaladvisoryexposurescancomplete"
KEY = "isExternalAdvisoryExposureScanComplete"
TEMPLATE = "spektrum-nemesiis-iis-aspnet-exposure"


def load():
    spec = importlib.util.spec_from_file_location(NAME, HERE / (NAME + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load()


def hit(host, matcher, url=None):
    f = finding(TEMPLATE, "IIS serving ASP.NET (advisory exposure fingerprint)", "info",
                ["spektrum-advisory", "iis", "aspnet", "tech"], host)
    f["matcher-name"] = matcher
    f["matched-at"] = url or ("https://" + host + "/")
    return f


def out(payload):
    return MODULE.transform(payload)["transformedResponse"]


class AdvisoryExposure(unittest.TestCase):
    def test_a_complete_scan_lists_matched_hosts_unique_and_sorted(self):
        r = out(scan([hit("www.example.com", "classic-aspnet"), hit("app.example.com", "aspnet-on-iis"),
                      hit("www.example.com", "aspnet-on-iis"),
                      hit("app.example.com", "aspnet-on-iis", "https://APP.example.com:443/login?x=1")]))
        self.assertIs(r[KEY], True)
        self.assertEqual(r["exposureHosts"], ["app.example.com", "www.example.com"])
        self.assertEqual(r["exposureTemplateIds"], [TEMPLATE])
        self.assertEqual(r["exposureMatches"], [
            {"templateId": TEMPLATE, "host": "app.example.com", "matcher": "aspnet-on-iis"},
            {"templateId": TEMPLATE, "host": "www.example.com", "matcher": "aspnet-on-iis"},
            {"templateId": TEMPLATE, "host": "www.example.com", "matcher": "classic-aspnet"}])
        self.assertEqual(r["severityScope"], "advisory")
        self.assertEqual(r["hostsScanned"], 3)
        self.assertTrue(r["evidenceItems"])

    def test_a_complete_scan_with_no_hit_is_complete_with_empty_lists(self):
        r = out(scan([]))
        self.assertIs(r[KEY], True)
        self.assertEqual((r["exposureHosts"], r["exposureTemplateIds"], r["exposureMatches"]), ([], [], []))
        self.assertNotIn("evidenceItems", r)

    def test_only_spektrum_templates_and_live_matches_count(self):
        r = out(scan([LOG4J, NOT_MATCHED]))
        self.assertIs(r[KEY], True)
        self.assertEqual(r["exposureHosts"], [])
        dead = hit("www.example.com", "classic-aspnet")
        dead["matcher-status"] = False
        self.assertEqual(out(scan([dead]))["exposureHosts"], [])

    def test_a_capped_scan_is_not_complete_but_still_lists_what_it_found(self):
        r = out(capped_scan(findings=[hit("www.example.com", "classic-aspnet")], total=1))
        self.assertIsNone(r[KEY])
        self.assertEqual(r["exposureHosts"], ["www.example.com"])
        r = out(capped_scan())
        self.assertIsNone(r[KEY])
        self.assertEqual(r["exposureHosts"], [])

    def test_a_failed_scan_lists_nothing_and_is_not_evaluated(self):
        for body in (EMPTY_SCAN, ERROR_ENVELOPE, {"not": "a scan"}, "not json"):
            result = MODULE.transform(body)
            self.assertIsNone(result["transformedResponse"][KEY], body)
            self.assertNotIn("exposureHosts", result["transformedResponse"], body)
            self.assertEqual(result["additionalInfo"]["dataCollection"]["status"], "error", body)

    def test_the_file_names_its_key_and_scope(self):
        self.assertEqual(MODULE.CRITERIA_KEY, KEY)
        self.assertEqual(MODULE.SCAN_SCOPE, "advisory")


if __name__ == "__main__":
    unittest.main()
