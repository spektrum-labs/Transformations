"""maliciousDomainBlockRate: allowed requests that matched the customer's own Allow List.

Two input shapes reach the transform. The bare category summary (Cisco Secure Access, and
Umbrella before the allow-list step) must behave exactly as before. The merged
{categorySummary, allowedThreatActivity} shape excludes allowed rows whose policycategories
carry a customer "Allow List" entry. Fixtures are synthetic.
"""
import copy
import importlib.util
import itertools
import unittest
from pathlib import Path

TRANSFORMATION_PATH = Path(__file__).with_name("maliciousdomainblockrate.py")
KEY = "maliciousDomainBlockRate"

MALWARE = {"id": 101, "type": "security", "label": "Malware"}
TUNNELING = {"id": 102, "type": "security", "label": "DNS Tunneling VPN"}
DYNAMIC_DNS = {"id": 103, "type": "security", "label": "Dynamic DNS"}
ALLOW_LIST = {"id": 900, "type": "customer", "label": "Allow List"}
BLOCK_LIST = {"id": 901, "type": "customer", "label": "Block List"}


def summary_row(category, requests, blocked):
    return {"category": category,
            "summary": {"requests": requests, "requestsblocked": blocked,
                        "requestsallowed": requests - blocked}}


def main_summary():
    return {"data": [
        summary_row(MALWARE, 403, 401),
        summary_row(TUNNELING, 1, 0),
        summary_row(DYNAMIC_DNS, 50, 0),
        summary_row({"id": 5, "type": "content", "label": "Games"}, 900, 0),
    ]}


_clock = itertools.count(1)


def activity_row(categories, policy, verdict="allowed", **extra):
    """One request; each call gets its own timestamp, so rows are distinct requests."""
    row = {"verdict": verdict, "timestamp": next(_clock), "domain": "example.invalid",
           "querytype": "A", "categories": categories, "policycategories": policy}
    row.update(extra)
    return row


def activity_rows(count, categories, policy, **extra):
    return [activity_row(categories, policy, **extra) for _ in range(count)]


def merged(activity, summary=None):
    return {"categorySummary": summary if summary is not None else main_summary(),
            "allowedThreatActivity": activity}


def load_transformation():
    spec = importlib.util.spec_from_file_location("umbrella_maliciousdomainblockrate", TRANSFORMATION_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MaliciousDomainBlockRateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = load_transformation()

    def run_t(self, payload):
        out = self.t.transform(copy.deepcopy(payload))
        info = out["additionalInfo"]
        return out["transformedResponse"], info["evaluation"], info

    def breakdown(self, result, label):
        return [b for b in result["categoryBreakdown"] if b["category"] == label][0]

    # --- single (legacy) shape -------------------------------------------------

    def test_single_shape_is_unchanged(self):
        result, evaluation, _ = self.run_t(main_summary())
        self.assertEqual(result[KEY], round(401 / 404 * 100, 2))
        self.assertEqual(result["threatRequests"], 404)
        self.assertEqual(result["threatRequestsBlocked"], 401)
        self.assertEqual(result["threatRequestsAllowed"], 3)
        self.assertNotIn("threatRequestsAllowListed", result)
        self.assertNotIn("allowListed", result["categoryBreakdown"][0])
        self.assertTrue(evaluation["failReasons"])
        self.assertEqual(len(evaluation["additionalFindings"]), 1)
        self.assertIn("Advisory category 'Dynamic DNS'", evaluation["additionalFindings"][0])

    def test_single_shape_all_blocked_passes(self):
        result, evaluation, _ = self.run_t({"data": [summary_row(MALWARE, 10, 10)]})
        self.assertEqual(result[KEY], 100.0)
        self.assertTrue(evaluation["passReasons"])
        self.assertIn("were blocked (100%)", evaluation["passReasons"][0])

    # --- merged shape ------------------------------------------------------------

    def test_allow_listed_allowed_rows_are_not_misses(self):
        rows = [activity_row([MALWARE], [ALLOW_LIST]), activity_row([MALWARE], [ALLOW_LIST])]
        result, evaluation, _ = self.run_t(merged({"data": rows}))
        malware = self.breakdown(result, "Malware")
        self.assertEqual(malware["allowListed"], 2)
        self.assertEqual(result["threatRequestsAllowListed"], 2)
        # Malware has 0 misses left; DNS Tunneling VPN's one request is still a miss.
        # Allow-listed requests leave the ratio: 401 blocked of (404 - 2) evaluated.
        self.assertEqual(result[KEY], round(401 / 402 * 100, 2))
        self.assertEqual(result["threatRequestsEvaluated"], 402)
        self.assertEqual(self.breakdown(result, "DNS Tunneling VPN")["allowListed"], 0)
        self.assertIn("2 request(s) to domains on the customer's own Allow List were not counted", evaluation["failReasons"][0])
        self.assertFalse([r for r in evaluation["failReasons"] if r.startswith("Malware:")])
        self.assertTrue([r for r in evaluation["failReasons"] if r.startswith("DNS Tunneling VPN:")])
        self.assertTrue(any("were not counted" in f for f in evaluation["additionalFindings"]))

    def test_one_allow_listed_miss_leaves_one(self):
        rows = [activity_row([MALWARE], [ALLOW_LIST])]
        result, _, _ = self.run_t(merged(rows))  # bare list is accepted too
        self.assertEqual(self.breakdown(result, "Malware")["allowListed"], 1)
        self.assertEqual(result[KEY], round(401 / 403 * 100, 2))

    def test_not_allow_listed_allowed_rows_still_count(self):
        rows = [activity_row([TUNNELING], [BLOCK_LIST]), activity_row([TUNNELING], []),
                activity_row([MALWARE], None)]
        result, _, _ = self.run_t(merged({"data": rows}))
        self.assertEqual(result["threatRequestsAllowListed"], 0)
        self.assertEqual(result[KEY], round(401 / 404 * 100, 2))

    def test_all_misses_allow_listed_passes(self):
        summary = {"data": [summary_row(MALWARE, 10, 8)]}
        rows = activity_rows(2, [MALWARE], [ALLOW_LIST])
        result, evaluation, _ = self.run_t(merged({"data": rows}, summary))
        self.assertEqual(result[KEY], 100.0)
        self.assertTrue(evaluation["passReasons"])
        self.assertIn("Allow List", evaluation["passReasons"][0])
        self.assertFalse(evaluation["failReasons"])

    def test_allow_list_match_is_by_type_and_label_not_id(self):
        other_org = {"id": 4242, "type": "customer", "label": "allow list"}
        wrong_type = {"id": 900, "type": "security", "label": "Allow List"}
        wrong_label = {"id": 900, "type": "customer", "label": "Allowed Apps"}
        rows = [activity_row([MALWARE], [other_org]), activity_row([MALWARE], [wrong_type]),
                activity_row([MALWARE], [wrong_label])]
        summary = {"data": [summary_row(MALWARE, 10, 5)]}  # room for the two untagged rows
        result, _, _ = self.run_t(merged(rows, summary))
        self.assertEqual(self.breakdown(result, "Malware")["allowListed"], 1)

    def test_larger_run_matches_the_worked_example(self):
        summary = {"data": [summary_row(MALWARE, 514, 512), summary_row(TUNNELING, 1, 0)]}
        rows = activity_rows(2, [MALWARE], [ALLOW_LIST])
        result, _, _ = self.run_t(merged({"data": rows}, summary))
        self.assertEqual(result["threatRequests"], 515)
        self.assertEqual(result[KEY], 99.81)  # 512 / (515 - 2) = 512 / 513

    def test_every_request_allow_listed_is_the_same_as_no_malicious_traffic(self):
        summary = {"data": [summary_row(MALWARE, 10, 0)]}
        rows = [activity_row([MALWARE], [ALLOW_LIST], domain="d%d.invalid" % n) for n in range(10)]
        result, evaluation, info = self.run_t(merged({"data": rows}, summary))
        zero, zero_eval, _ = self.run_t(merged({"data": []}, {"data": [summary_row(MALWARE, 0, 0)]}))
        self.assertEqual(result[KEY], 100.0)
        self.assertEqual(result[KEY], zero[KEY])
        self.assertEqual(result["threatRequestsAllowListed"], 10)
        self.assertEqual(info["dataCollection"]["status"], "success")
        self.assertTrue(evaluation["passReasons"][0].startswith(
            "No DNS requests to malicious categories were observed"))
        self.assertFalse(evaluation["failReasons"])
        findings = " ".join(evaluation["additionalFindings"])
        self.assertIn("10 request(s) to domains on the customer's own Allow List were not counted", findings)
        self.assertIn("'Malware': 10 request(s)", findings)
        self.assertNotIn("invalid", findings)  # no customer domain names in the output
        self.assertNotIn("malicious", findings)

    def test_one_non_allow_listed_request_still_counts_against_the_rate(self):
        summary = {"data": [summary_row(MALWARE, 10, 0)]}
        rows = activity_rows(9, [MALWARE], [ALLOW_LIST]) + [activity_row([MALWARE], [])]
        result, evaluation, _ = self.run_t(merged({"data": rows}, summary))
        self.assertEqual(result[KEY], 0.0)
        self.assertTrue(evaluation["failReasons"])

    def test_no_threat_requests_before_any_exclusion_still_passes(self):
        summary = {"data": [summary_row(MALWARE, 0, 0)]}
        result, evaluation, info = self.run_t(merged({"data": []}, summary))
        self.assertEqual(result[KEY], 100.0)
        self.assertEqual(info["dataCollection"]["status"], "success")
        self.assertIn("No DNS requests to malicious categories were observed", evaluation["passReasons"][0])

    def test_allow_listed_count_is_capped_at_allowed(self):
        rows = activity_rows(5, [MALWARE], [ALLOW_LIST])
        result, _, _ = self.run_t(merged(rows))
        self.assertEqual(self.breakdown(result, "Malware")["allowListed"], 2)
        self.assertEqual(result["threatRequestsAllowListed"], 2)
        self.assertEqual(result[KEY], round(401 / 402 * 100, 2))

    def test_advisory_category_allow_listed_rows_are_ignored(self):
        rows = [activity_row([DYNAMIC_DNS], [ALLOW_LIST]),
                activity_row([{"id": 7, "type": "security", "label": "Newly Seen Domains"}], [ALLOW_LIST])]
        result, _, _ = self.run_t(merged(rows))
        self.assertEqual(result["threatRequestsAllowListed"], 0)
        self.assertEqual(result["advisoryCategoriesExcluded"], 1)
        self.assertEqual(result[KEY], round(401 / 404 * 100, 2))

    def test_non_security_categories_in_a_row_are_ignored(self):
        rows = [activity_row([{"id": 5, "type": "content", "label": "Games"}], [ALLOW_LIST])]
        result, _, _ = self.run_t(merged(rows))
        self.assertEqual(result["threatRequestsAllowListed"], 0)

    def test_row_in_two_security_categories_counts_for_each(self):
        rows = [activity_row([MALWARE, TUNNELING], [ALLOW_LIST])]
        result, _, _ = self.run_t(merged(rows))
        self.assertEqual(self.breakdown(result, "Malware")["allowListed"], 1)
        self.assertEqual(self.breakdown(result, "DNS Tunneling VPN")["allowListed"], 1)
        self.assertEqual(result[KEY], round(401 / 402 * 100, 2))

    def test_summary_rows_sharing_a_label_are_matched_by_id_only(self):
        legacy = {"id": 65, "type": "security", "label": "Malware"}
        current = {"id": 999, "type": "security", "label": "Malware"}
        summary = {"data": [summary_row(legacy, 300, 297), summary_row(current, 3, 0)]}
        rows = activity_rows(3, [legacy], [ALLOW_LIST])
        result, _, _ = self.run_t(merged({"data": rows}, summary))
        self.assertEqual([b["allowListed"] for b in result["categoryBreakdown"]], [3, 0])
        self.assertEqual(result["threatRequestsAllowListed"], 3)
        # The three misses in the second row are all still counted: 297 / (303 - 3).
        self.assertEqual(result[KEY], round(297 / 300 * 100, 2))

    def test_label_is_the_key_only_when_the_summary_row_has_no_id(self):
        bare = {"type": "security", "label": "Malware"}
        summary = {"data": [summary_row(bare, 10, 8)]}
        rows = activity_rows(2, [bare], [ALLOW_LIST])
        result, _, _ = self.run_t(merged({"data": rows}, summary))
        self.assertEqual(result["threatRequestsAllowListed"], 2)

    def test_summary_row_with_an_id_ignores_label_only_activity(self):
        rows = activity_rows(2, [{"type": "security", "label": "Malware"}], [ALLOW_LIST])
        result, _, _ = self.run_t(merged({"data": rows}))
        self.assertEqual(result["threatRequestsAllowListed"], 0)

    def test_duplicated_allow_listed_row_cannot_absorb_a_visible_miss(self):
        summary = {"data": [summary_row(MALWARE, 100, 98)]}
        listed = activity_row([MALWARE], [ALLOW_LIST])
        miss = activity_row([MALWARE], [])
        result, evaluation, _ = self.run_t(merged({"data": [listed, dict(listed), miss]}, summary))
        # Deduplicated: one listed row, one visible miss; 98 / 99, not a pass.
        self.assertEqual(result["threatRequestsAllowListed"], 1)
        self.assertEqual(result[KEY], round(98 / 99 * 100, 2))
        self.assertTrue(evaluation["failReasons"])
        self.assertFalse(evaluation["passReasons"])

    def test_visible_misses_cap_the_exclusion_when_the_window_is_skewed(self):
        # The summary says 2 allowed; the activity shows 1 listed and 2 other allowed rows.
        summary = {"data": [summary_row(MALWARE, 100, 98)]}
        rows = activity_rows(1, [MALWARE], [ALLOW_LIST]) + activity_rows(2, [MALWARE], [])
        result, evaluation, _ = self.run_t(merged({"data": rows}, summary))
        self.assertEqual(result["threatRequestsAllowListed"], 0)
        self.assertEqual(result[KEY], 98.0)
        self.assertTrue(evaluation["failReasons"])

    def test_blocked_row_carrying_an_allow_list_tag_is_not_excluded(self):
        rows = [activity_row([MALWARE], [ALLOW_LIST], verdict="blocked"),
                activity_row([MALWARE], [ALLOW_LIST], verdict="BLOCKED"),
                activity_row([MALWARE], [ALLOW_LIST], verdict=None)]
        result, _, _ = self.run_t(merged({"data": rows}))
        self.assertEqual(result["threatRequestsAllowListed"], 0)

    def test_row_without_timestamp_domain_or_identity_is_keyed_by_its_content(self):
        row = {"verdict": "allowed", "categories": [MALWARE], "policycategories": [ALLOW_LIST]}
        other = dict(row, categories=[MALWARE, TUNNELING])
        result, _, _ = self.run_t(merged({"data": [row, dict(row), other]}))
        self.assertEqual(self.breakdown(result, "Malware")["allowListed"], 2)

    def test_the_same_request_served_twice_counts_once(self):
        # Room for 3 misses and 2 distinct listed requests: without de-dup the repeats
        # would raise the exclusion from 2 to 3.
        summary = {"data": [summary_row(MALWARE, 100, 97)]}
        one, two = activity_row([MALWARE], [ALLOW_LIST]), activity_row([MALWARE], [ALLOW_LIST])
        rows = [one, dict(one), dict(one), two, dict(two)]
        result, _, _ = self.run_t(merged({"data": rows}, summary))
        self.assertEqual(result["threatRequestsAllowListed"], 2)

    def test_only_customer_allow_list_exactly_matches(self):
        # normalise() drops case, spaces, hyphens and underscores, so "allow-list" matches;
        # a different word or an extra prefix or suffix does not.
        summary = {"data": [summary_row(MALWARE, 100, 90)]}
        for entry, counted in (
                ({"type": "customer", "label": "Allow List"}, 1),
                ({"type": "Customer", "label": "allow-list"}, 1),
                ({"type": "customer", "label": "Block List"}, 0),
                ({"type": "security", "label": "Allow List"}, 0),
                ({"type": "application", "label": "Allow List"}, 0),
                ({"type": "customer", "label": "Allow List Old"}, 0),
                ({"type": "customer", "label": "My Allow List"}, 0),
                ({"label": "Allow List"}, 0)):
            with self.subTest(entry=entry):
                rows = [activity_row([MALWARE], [entry])]
                result, _, _ = self.run_t(merged({"data": rows}, summary))
                self.assertEqual(result["threatRequestsAllowListed"], counted)

    def test_identity_is_part_of_the_request_key(self):
        rows = [activity_row([MALWARE], [ALLOW_LIST], timestamp=1, identities=[{"id": n}]) for n in (1, 2)]
        result, _, _ = self.run_t(merged({"data": rows}))
        self.assertEqual(result["threatRequestsAllowListed"], 2)

    def test_reported_totals_stay_raw_and_evaluated_excludes_allow_listed(self):
        rows = activity_rows(2, [MALWARE], [ALLOW_LIST])
        result, _, _ = self.run_t(merged(rows))
        self.assertEqual(result["threatRequests"], 404)
        self.assertEqual(result["threatRequestsEvaluated"], 402)

    # --- fail toward the stricter result ----------------------------------------------

    def assert_no_exclusion(self, payload, reason_part):
        result, evaluation, _ = self.run_t(payload)
        self.assertEqual(result["threatRequestsAllowListed"], 0)
        self.assertEqual(result[KEY], round(401 / 404 * 100, 2))
        self.assertTrue(evaluation["failReasons"])
        finding = [f for f in evaluation["additionalFindings"] if f.startswith("allow-list exclusion not applied")]
        self.assertEqual(len(finding), 1)
        self.assertIn(reason_part, finding[0])

    def rows_that_would_exclude(self):
        return activity_rows(2, [MALWARE], [ALLOW_LIST])

    def test_step_error_marker_applies_no_exclusion(self):
        marker = {"stepError": True, "statusCode": 403, "errorSummary": "the vendor returned HTTP 403"}
        self.assert_no_exclusion(merged(marker), "read failed")

    def test_missing_activity_applies_no_exclusion(self):
        self.assert_no_exclusion({"categorySummary": main_summary()}, "no allowed-request activity")
        self.assert_no_exclusion(merged(None), "no allowed-request activity")

    def test_garbage_activity_applies_no_exclusion(self):
        for garbage in ("oops", 7, {"unexpected": []}, {"data": "x"}):
            self.assert_no_exclusion(merged(garbage), "recognised shape")

    def test_top_level_truncation_flag_applies_no_exclusion(self):
        payload = merged({"data": self.rows_that_would_exclude()})
        payload["paginationTruncated"] = True
        self.assert_no_exclusion(payload, "truncated")

    def test_pagination_stats_truncation_flag_applies_no_exclusion(self):
        payload = merged({"data": self.rows_that_would_exclude()})
        payload["paginationStats"] = {"allowedThreatActivity": {"paginationTruncated": True}}
        self.assert_no_exclusion(payload, "truncated")

    def test_truncation_flag_on_the_activity_body_applies_no_exclusion(self):
        payload = merged({"data": self.rows_that_would_exclude(), "paginationTruncated": True})
        self.assert_no_exclusion(payload, "truncated")

    def test_complete_pagination_marker_does_not_block_exclusion(self):
        payload = merged({"data": self.rows_that_would_exclude()})
        payload["paginationStats"] = {"allowedThreatActivity": {"paginationTruncated": False}}
        result, _, _ = self.run_t(payload)
        self.assertEqual(result["threatRequestsAllowListed"], 2)

    def test_empty_activity_is_applied_with_nothing_to_exclude(self):
        result, evaluation, _ = self.run_t(merged({"data": []}))
        self.assertEqual(result["threatRequestsAllowListed"], 0)
        self.assertEqual(result[KEY], round(401 / 404 * 100, 2))
        self.assertFalse([f for f in evaluation["additionalFindings"]
                          if "not applied" in f or "not counted" in f])

    def test_bad_main_summary_is_not_evaluated_as_a_pass(self):
        for bad in ({"data": []}, {"unexpected": 1}, [], "nonsense", None):
            payload = {"categorySummary": bad,
                       "allowedThreatActivity": {"data": self.rows_that_would_exclude()}}
            result, evaluation, _ = self.run_t(payload)
            self.assertEqual(result[KEY], 0.0)
            self.assertTrue(evaluation["failReasons"])
            self.assertFalse(evaluation["passReasons"])

    def test_no_threat_categories_in_single_shape_fails_as_before(self):
        result, evaluation, _ = self.run_t({"data": []})
        self.assertEqual(result[KEY], 0.0)
        self.assertTrue(evaluation["failReasons"])

    def test_invalid_input_reports_a_transformation_error(self):
        out = self.t.transform("{not json")
        self.assertEqual(out["transformedResponse"][KEY], 0.0)
        self.assertEqual(out["additionalInfo"]["transformation"]["status"], "error")


    def test_a_float_allowed_count_still_caps_the_exclusion(self):
        summary = {"data": [{"category": MALWARE, "summary": {"requests": 10, "requestsblocked": 0, "requestsallowed": 5.0}}]}
        result, _, _ = self.run_t(merged(activity_rows(8, [MALWARE], [ALLOW_LIST]), summary))
        self.assertEqual(result["threatRequestsAllowListed"], 5)

    def test_a_bool_allowed_count_is_ignored_not_read_as_one(self):
        summary = {"data": [{"category": MALWARE, "summary": {"requests": 10, "requestsblocked": 0, "requestsallowed": True}}]}
        result, _, _ = self.run_t(merged(activity_rows(8, [MALWARE], [ALLOW_LIST]), summary))
        self.assertEqual(result["threatRequestsAllowListed"], 8)


    def test_a_nan_or_infinite_allowed_count_falls_back_to_the_misses(self):
        for bad in (float("nan"), float("inf")):
            summary = {"data": [{"category": MALWARE, "summary": {"requests": 10, "requestsblocked": 0, "requestsallowed": bad}}]}
            result, _, info = self.run_t(merged(activity_rows(8, [MALWARE], [ALLOW_LIST]), summary))
            self.assertEqual(result["threatRequestsAllowListed"], 8)
            self.assertEqual(info["transformation"]["status"], "success")


GLOBAL_ALLOW = {"id": 501, "type": "customer", "label": "Global Allow List"}
PARTNER_ALLOW = {"id": 502, "type": "customer", "label": "Partner Exceptions"}
KNOWN_BAD = {"id": 503, "type": "customer", "label": "Known Bad"}
APP_LIST = {"id": 504, "type": "customer", "label": "Sanctioned Apps"}


def dest_list(entry, access):
    return {"id": entry["id"], "name": entry["label"], "access": access, "isGlobal": False}


def destination_lists(*lists):
    """Cisco's envelope: status, meta and a data array of lists."""
    return {"status": {"code": 200, "text": "OK"},
            "meta": {"page": 1, "limit": 100, "total": len(lists)},
            "data": list(lists)}


ORG_LISTS = destination_lists(
    dest_list(GLOBAL_ALLOW, "allow"), dest_list(PARTNER_ALLOW, "allow"),
    dest_list(KNOWN_BAD, "block"), dest_list(APP_LIST, "none"))


class DestinationListTests(unittest.TestCase):
    """Any allow list is recognised through the destination lists; the label rule is the fallback."""

    @classmethod
    def setUpClass(cls):
        cls.t = load_transformation()

    def run_t(self, activity, lists, summary=None, **extra):
        payload = merged(activity, summary)
        if lists is not None:
            payload["destinationLists"] = lists
        payload.update(extra)
        out = self.t.transform(copy.deepcopy(payload))
        return out["transformedResponse"], out["additionalInfo"]["evaluation"]["additionalFindings"]

    def finding(self, findings, start):
        found = [f for f in findings if f.startswith(start)]
        self.assertEqual(len(found), 1, findings)
        return found[0]

    def test_custom_named_allow_list_is_excluded_by_its_id(self):
        rows = [activity_row([MALWARE], [PARTNER_ALLOW], domain="a.example.invalid"),
                activity_row([MALWARE], [PARTNER_ALLOW], domain="b.example.invalid")]
        result, findings = self.run_t(rows, ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 2)
        self.assertEqual(result[KEY], round(401 / 402 * 100, 2))
        self.assertIn("2 allowed request(s) matched by list id, 0 by the label",
                      self.finding(findings, "Allow-list rule"))
        self.assertEqual(self.finding(findings, "2 allowed request(s) excluded"),
                         "2 allowed request(s) excluded, matched by allow list 'Partner Exceptions'.")
        self.assertNotIn("example.invalid", " ".join(findings))

    def test_global_allow_list_is_excluded(self):
        rows = activity_rows(2, [MALWARE], [GLOBAL_ALLOW])
        result, findings = self.run_t(rows, ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 2)
        self.assertIn("matched by allow list 'Global Allow List'", self.finding(findings, "2 allowed request(s) excluded"))

    def test_the_rule_line_counts_only_allow_lists(self):
        _, findings = self.run_t(activity_rows(1, [MALWARE], [GLOBAL_ALLOW]), ORG_LISTS)
        self.assertIn("(2 of 4 list(s) read allow)", self.finding(findings, "Allow-list rule"))

    def test_a_label_allow_list_entry_with_an_unknown_id_falls_back_to_the_label_rule(self):
        # ALLOW_LIST's id (900) is not among the organisation's destination lists.
        rows = activity_rows(2, [MALWARE], [ALLOW_LIST])
        result, findings = self.run_t(rows, ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 2)
        self.assertIn("0 allowed request(s) matched by list id, 2 by the label", self.finding(findings, "Allow-list rule"))
        self.assertEqual(self.finding(findings, "2 allowed request(s) excluded"),
                         "2 allowed request(s) excluded, matched by allow list 'Allow List'.")
        # an unknown id with another label is still not an allow list
        result, _ = self.run_t(activity_rows(2, [MALWARE], [dict(ALLOW_LIST, label="Allowed Apps")]), ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 0)

    def test_a_label_allow_list_entry_whose_id_is_a_known_block_list_is_not_excluded(self):
        for access in ("block", "none", "url_proxy"):
            lists = destination_lists(dict(dest_list(KNOWN_BAD, access)))
            mislabelled = dict(KNOWN_BAD, label="Allow List")
            result, findings = self.run_t(activity_rows(2, [MALWARE], [mislabelled]), lists)
            self.assertEqual(result["threatRequestsAllowListed"], 0, access)
            self.assertIn("0 allowed request(s) matched by list id, 0 by the label",
                          self.finding(findings, "Allow-list rule"))

    def test_an_id_match_beats_a_label_match_on_the_same_row(self):
        rows = activity_rows(1, [MALWARE], [ALLOW_LIST, PARTNER_ALLOW])
        _, findings = self.run_t(rows, ORG_LISTS)
        self.assertIn("1 allowed request(s) matched by list id, 0 by the label",
                      self.finding(findings, "Allow-list rule"))
        self.assertIn("allow list 'Partner Exceptions'", self.finding(findings, "1 allowed request(s) excluded"))

    def test_a_block_list_on_an_allowed_row_is_not_excluded(self):
        # Even one named "Allow List": the id says it blocks, and the id decides.
        mislabelled = dict(KNOWN_BAD, label="Allow List")
        rows = [activity_row([MALWARE], [KNOWN_BAD]), activity_row([MALWARE], [mislabelled])]
        result, findings = self.run_t(rows, ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 0)
        self.assertEqual(result[KEY], round(401 / 404 * 100, 2))
        self.assertFalse([f for f in findings if "matched by allow list" in f])

    def test_an_application_list_is_not_excluded(self):
        result, _ = self.run_t(activity_rows(2, [MALWARE], [APP_LIST]), ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 0)

    def test_an_entry_that_is_not_a_customer_list_is_not_excluded(self):
        result, _ = self.run_t(activity_rows(2, [MALWARE], [dict(PARTNER_ALLOW, type="security")]), ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 0)

    def test_an_empty_destination_list_makes_every_id_unknown_so_the_label_rule_applies(self):
        rows = activity_rows(2, [MALWARE], [ALLOW_LIST]) + activity_rows(1, [MALWARE], [PARTNER_ALLOW])
        summary = {"data": [summary_row(MALWARE, 10, 5)]}
        for lists in (destination_lists(), []):
            result, findings = self.run_t(rows, lists, summary)
            # the "Allow List" label still counts; a custom name cannot be recognised without its list
            self.assertEqual(result["threatRequestsAllowListed"], 2)
            self.assertIn("(0 of 0 list(s) read allow); 0 allowed request(s) matched by list id, 2 by the label",
                          self.finding(findings, "Allow-list rule"))
        result, _ = self.run_t(activity_rows(2, [MALWARE], [PARTNER_ALLOW]), destination_lists())
        self.assertEqual(result["threatRequestsAllowListed"], 0)

    def test_ids_match_as_text_and_a_missing_id_falls_back_to_the_label(self):
        lists = destination_lists({"id": "502", "name": "Partner Exceptions", "access": "ALLOW"})
        result, _ = self.run_t(activity_rows(1, [MALWARE], [PARTNER_ALLOW]), lists)
        self.assertEqual(result["threatRequestsAllowListed"], 1)
        result, _ = self.run_t(activity_rows(1, [MALWARE], [{"type": "customer", "label": "Allow List"}]), lists)
        self.assertEqual(result["threatRequestsAllowListed"], 1)
        result, _ = self.run_t(activity_rows(1, [MALWARE], [{"type": "customer", "label": "Other"}]), lists)
        self.assertEqual(result["threatRequestsAllowListed"], 0)

    def test_an_unwrapped_list_of_destination_lists_is_read(self):
        result, _ = self.run_t(activity_rows(1, [MALWARE], [PARTNER_ALLOW]), ORG_LISTS["data"])
        self.assertEqual(result["threatRequestsAllowListed"], 1)

    def test_every_eng_1410_safeguard_still_applies(self):
        # verdict allowed only, one count per request, and the allowed-minus-visible-misses cap
        blocked = activity_row([MALWARE], [PARTNER_ALLOW], verdict="blocked")
        result, _ = self.run_t([blocked], ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 0)
        listed = activity_row([MALWARE], [PARTNER_ALLOW])
        summary = {"data": [summary_row(MALWARE, 100, 98)]}
        result, _ = self.run_t([listed, dict(listed), activity_row([MALWARE], [])], ORG_LISTS, summary)
        self.assertEqual(result["threatRequestsAllowListed"], 1)
        self.assertEqual(result[KEY], round(98 / 99 * 100, 2))
        result, _ = self.run_t(activity_rows(5, [MALWARE], [PARTNER_ALLOW]), ORG_LISTS)
        self.assertEqual(result["threatRequestsAllowListed"], 2)

    def test_counts_are_reported_per_list_capped_at_ten_lists_with_the_rest_totalled(self):
        entries = [{"id": 600 + n, "type": "customer", "label": "List %02d" % n} for n in range(12)]
        lists = destination_lists(*[dest_list(e, "allow") for e in entries])
        summary = {"data": [summary_row(MALWARE, 100, 0)]}
        # list n lets n + 1 requests through, so the smallest two (00 and 01) fall outside the cap
        rows = [activity_row([MALWARE], [e], domain="h%d.example.invalid" % i)
                for n, e in enumerate(entries) for i in range(n + 1)]
        result, findings = self.run_t(rows, lists, summary)
        self.assertEqual(result["threatRequestsAllowListed"], 78)
        shown = [f for f in findings if "matched by allow list" in f]
        self.assertEqual(len(shown), 10)
        self.assertEqual(shown[0], "12 allowed request(s) excluded, matched by allow list 'List 11'.")
        self.assertEqual(self.finding(findings, "2 more allow list(s)"),
                         "2 more allow list(s) not shown: 3 allowed request(s) excluded.")
        self.assertNotIn("example.invalid", " ".join(findings))

    def test_a_list_name_is_one_short_line(self):
        long_name = "Partner\nExceptions " + "x" * 200
        lists = destination_lists({"id": 777, "name": long_name, "access": "allow"})
        entry = {"id": 777, "type": "customer", "label": long_name}
        _, findings = self.run_t(activity_rows(1, [MALWARE], [entry]), lists)
        line = self.finding(findings, "1 allowed")
        name = line.split("'")[1]
        self.assertEqual(len(name), 80)
        self.assertTrue(name.startswith("Partner Exceptions xxx"))
        self.assertNotIn("\n", line)
        _, findings = self.run_t(activity_rows(1, [MALWARE], [{"id": 777, "type": "customer"}]), lists)
        self.assertIn("matched by allow list 'unnamed list'", self.finding(findings, "1 allowed"))

    def test_only_excluded_requests_are_counted_against_a_list(self):
        # The summary leaves room for 2 allowed, one is a visible miss: one exclusion.
        summary = {"data": [summary_row(MALWARE, 100, 98)]}
        rows = [activity_row([MALWARE], [PARTNER_ALLOW]), activity_row([MALWARE], [PARTNER_ALLOW]),
                activity_row([MALWARE], [])]
        result, findings = self.run_t(rows, ORG_LISTS, summary)
        self.assertEqual(result["threatRequestsAllowListed"], 1)
        self.assertEqual(self.finding(findings, "1 allowed"),
                         "1 allowed request(s) excluded, matched by allow list 'Partner Exceptions'.")

    # --- fallback to the ENG-1410 label rule -------------------------------------------

    def assert_label_rule(self, lists, reason_part, **extra):
        rows = (activity_rows(1, [MALWARE], [ALLOW_LIST]) + activity_rows(1, [MALWARE], [PARTNER_ALLOW]))
        summary = {"data": [summary_row(MALWARE, 10, 5)]}
        result, findings = self.run_t(rows, lists, summary, **extra)
        # the "Allow List" row is excluded, the custom-named list is not recognised
        self.assertEqual(result["threatRequestsAllowListed"], 1)
        rule = self.finding(findings, "Allow-list rule")
        self.assertIn('the list named "Allow List" only', rule)
        self.assertIn(reason_part, rule)

    def test_step_error_marker_falls_back_to_the_label_rule(self):
        self.assert_label_rule(
            {"stepError": True, "statusCode": 403, "errorSummary": "the vendor returned HTTP 403"},
            "read failed (the vendor returned HTTP 403, HTTP 403)")

    def test_missing_destination_lists_fall_back_to_the_label_rule(self):
        self.assert_label_rule(None, "no destination-list read was returned")

    def test_garbage_destination_lists_fall_back_to_the_label_rule(self):
        for garbage in ("oops", 7, {"unexpected": []}, {"data": "x"}, [1, 2], {"data": [{"name": "x"}]}):
            self.assert_label_rule(garbage, "recognised shape")

    def test_truncated_destination_lists_fall_back_to_the_label_rule(self):
        # The platform marks a truncated read in paginationStats[key] and the top-level flag together.
        self.assert_label_rule(ORG_LISTS, "truncated", paginationTruncated=True, paginationStats={
            "allowedThreatActivity": {"paginationTruncated": False},
            "destinationLists": {"paginationTruncated": True}})
        self.assert_label_rule(dict(ORG_LISTS, paginationTruncated=True), "truncated")

    def test_a_truncated_destination_list_read_does_not_discard_a_complete_activity_read(self):
        stats = {"allowedThreatActivity": {"paginationTruncated": False},
                 "destinationLists": {"paginationTruncated": True}}
        self.assert_label_rule(ORG_LISTS, "truncated", paginationTruncated=True, paginationStats=stats)

    def test_a_truncated_activity_read_still_applies_no_exclusion(self):
        stats = {"allowedThreatActivity": {"paginationTruncated": True},
                 "destinationLists": {"paginationTruncated": False}}
        result, findings = self.run_t(activity_rows(2, [MALWARE], [PARTNER_ALLOW]), ORG_LISTS,
                                      paginationTruncated=True, paginationStats=stats)
        self.assertEqual(result["threatRequestsAllowListed"], 0)
        self.finding(findings, "allow-list exclusion not applied")
        self.assertFalse([f for f in findings if f.startswith("Allow-list rule")])

    def test_the_old_single_summary_shape_gets_no_destination_list_findings(self):
        out = self.t.transform(copy.deepcopy(main_summary()))
        findings = out["additionalInfo"]["evaluation"]["additionalFindings"]
        self.assertEqual(len(findings), 1)
        self.assertIn("Advisory category", findings[0])


if __name__ == "__main__":
    unittest.main()
