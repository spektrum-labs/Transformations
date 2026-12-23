"""The five DNSFilter Secure Web Gateways checks read DNSFilter's real JSON bodies and fail closed.

isCSAMFilteringEnforced and isThreatCategoryFilteringEnabled read GET /v1/policies (JSON:API, policy fields under
`attributes`, attachments under `relationships`). isRoamingClientAutoUpdateEnabled reads
GET /v1/organizations/settings (a bare one-record list). roamingClientProtectedPercentage and
unprotectedRoamingClientsCount read GET /v1/user_agents/counts (a flat counts object). Every fixture below is
synthetic: made-up ids and names in the shape the API returns.

Each class runs twice: on the plain interpreter and in the production RestrictedPython sandbox replica.
"""
import importlib.util
import json
import types
import unittest
from pathlib import Path

try:
    import RestrictedPython  # noqa: F401  the production sandbox replica needs it
    HAVE_SANDBOX = True
except ImportError:
    HAVE_SANDBOX = False

HERE = Path(__file__).resolve().parent
IWF, ARACHNID, MALWARE, PHISHING, BOTNET, CRYPTO = 56, 69, 66, 52, 54, 55
FULL = [IWF, ARACHNID, MALWARE, PHISHING, BOTNET, CRYPTO, 2, 9]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sandboxed(filename):
    sandbox = load(HERE.parents[2] / "tools" / "restricted_sandbox.py", "dnsfilter_swg_sandbox_" + filename)
    loaded = sandbox.load((HERE / filename).read_text(), filename)
    return types.SimpleNamespace(transform=loaded["transform"])


def policy(pid, categories, org=4242, in_use=True, allow_list_only=False, deleted_at=None, name="Example Policy",
           disable_iwf=False, global_policy=False, ip=None, relationships=True):
    """One policy as GET /v1/policies returns it (synthetic values). relationships=False leaves out the
    relationships object (the attribute fields stay)."""
    attached = [{"id": "7001", "type": "networks"}] if in_use else []
    record = {"id": str(pid), "type": "policies",
              "attributes": {"name": name, "organization_id": org, "blacklist_categories": categories,
                             "allow_list_only": allow_list_only, "deleted_at": deleted_at,
                             "disable_iwf_blocking": disable_iwf, "is_global_policy": global_policy,
                             "clientless_count": 0, "policy_ip_id": ip},
              "relationships": {"organization": {"data": {"id": str(org), "type": "organizations"}},
                                "networks": {"data": attached}, "mac_addresses": {"data": []},
                                "scheduled_policies": {"data": []}, "network_subnets": {"data": []},
                                "user_agents": {"data": []}, "agent_local_users": {"data": []},
                                "collections": {"data": []}}}
    if not relationships:
        del record["relationships"]  # policy_ip_id and clientless_count stay, as the API always sends them
    return record


def shared(pid, categories, **kw):
    """A vendor-global policy as the API returns it with include_global_policies=true: owned by another org."""
    kw.setdefault("org", 9999)
    kw.setdefault("name", "Shared Policy")
    return policy(pid, categories, global_policy=True, **kw)


def raw(*items):
    """The raw vendor body; Token-Service strips `data`, so most tests pass the bare list instead."""
    return {"data": list(items), "links": {"self": "https://api.example.invalid/v1/policies"}}


def paged(body, truncated=False, report=True):
    """The workflow shape: the policies step stores its body under `policies` and, with reportPagination, adds the
    engine's paging report beside it (paginationStats, and a top-level paginationTruncated only when cut off)."""
    out = {"policies": body}
    if report:
        out["paginationStats"] = {"policies": {"paginationTruncated": truncated}}
    if truncated:
        out["paginationTruncated"] = True
    return out


def enriched(data, status="passed"):
    return {"data": data, "validation": {"status": status, "errors": [], "warnings": []}}


def counts(protected=0, unprotected=0, bypassed=0, pending=0, uninstalled=0):
    return {"protected": protected, "unprotected": unprotected, "bypassed": bypassed,
            "pending_uninstall": pending, "uninstalled": uninstalled,
            "all": protected + unprotected + bypassed + pending + uninstalled}


def settings(auto_update=True, org=4242):
    """GET /v1/organizations/settings: a bare list with one record (synthetic values)."""
    return [{"id": org, "name": "Example Org", "user_agents_auto_update": auto_update,
             "pin_protected_uninstall": True, "filtering_method": "dns_filtering"}]


def agent(state="protected", kind="windows", version="1.2.3", status="active", auto=None):
    """One roaming client as GET /v1/user_agents returns it (synthetic values; no host names are used)."""
    return {"id": "9001", "type": "user_agents",
            "attributes": {"agent_type": kind, "agent_version": version, "agent_state": state, "status": status,
                           "device_setting": {"auto_updates": auto}}}


def agents_body(*items, more=False):
    link = "https://api.example.invalid/v1/user_agents?page%5Bnumber%5D=2" if more else None
    return {"data": list(items), "links": {"self": "https://api.example.invalid/v1/user_agents", "next": link}}


AUTH_FAIL = "DNSFilter refused the request (not authorised)"
TRANSIENT_FAIL, TRANSIENT_REC = "DNSFilter did not return usable data for this request", "Run the check again later."
FORMAT_FAIL = "DNSFilter returned data in an unexpected format"
FORMAT_REC = "No action is needed from you; contact Spektrum support if this persists."
MULTI_FAIL = "The DNSFilter response covers more than one organisation"
MULTI_REC = ("Check that the organisation ID on the connection is your own DNSFilter organisation ID and the API key belongs to it.")
PARTIAL_FAIL = "Only part of the DNSFilter policy list could be read, so this check is not evaluated rather than judging part of it"
PARTIAL_REC = "No change is needed to your policies; if this keeps appearing, contact Spektrum support."
EMPTY_REC = ("If devices leave the office network, install the DNSFilter roaming client on them; this check is measured once at "
             "least one client is active. If filtering is done through DNSFilter networks only, nothing needs to change.")
# Words that would tell a customer to re-run or to look at permissions: only the matching causes may carry them.
RERUN_WORDS = ("again later", "re-run", "Re-run", "API key", "permission")


def reasons(out, which="failReasons"):
    return " | ".join(out["additionalInfo"]["evaluation"][which])


def all_text(out):
    evaluation = out["additionalInfo"]["evaluation"]
    return " | ".join(evaluation["passReasons"] + evaluation["failReasons"] + evaluation["recommendations"]
                      + evaluation["additionalFindings"])


class Base:
    WRAP_EXTRA = {}
    KEY = None
    FILE = None
    SANDBOX = False

    @classmethod
    def setUpClass(cls):
        if cls.SANDBOX:
            cls.t = sandboxed(cls.FILE)
        else:
            cls.t = load(HERE / cls.FILE, "dnsfilter_swg_" + cls.FILE[:-3])

    def verdict(self, out):
        return out["transformedResponse"][self.KEY]

    def not_measured(self, out, raised=False):
        self.assertIsNone(self.verdict(out))
        self.assertEqual(out["additionalInfo"]["dataCollection"]["status"], "error")
        self.assertTrue(out["additionalInfo"]["dataCollection"]["errors"])
        self.assertEqual(out["additionalInfo"]["evaluation"]["passReasons"], [])
        if not raised:
            self.assertEqual(out["additionalInfo"]["transformation"]["errors"], [])

    def measured(self, out):
        self.assertEqual(out["additionalInfo"]["dataCollection"]["status"], "success")

    # The negative battery every check shares: nothing here may pass.
    JUNK = ({}, "{}", None, [], 7, "not json at all", {"error": "Not Authorized"}, {"errors": [{"detail": "forbidden"}]},
            {"message": "Rate limit exceeded"}, {"error": "You do not belong to any active organizations"},
            {"hello": "world"}, {"data": {"id": 1}}, [[]], ["garbage"], [{}], "<html>429</html>")

    def test_bodies_that_prove_nothing_are_not_measured(self):
        for body in self.JUNK:
            with self.subTest(body=str(body)[:40]):
                out = self.t.transform(body)
                self.assertIsNone(self.verdict(out))
                self.assertEqual(out["additionalInfo"]["dataCollection"]["status"], "error")
                self.assertEqual(out["additionalInfo"]["evaluation"]["passReasons"], [])

    def test_failed_validation_is_not_measured(self):
        self.not_measured(self.t.transform(enriched(self.GOOD, status="failed")))

    def test_malformed_json_is_not_measured(self):
        out = self.t.transform("{not json")
        self.not_measured(out, raised=True)
        self.assertTrue(out["additionalInfo"]["transformation"]["errors"])

    def test_the_raw_body_enriched_body_and_string_read_the_same(self):
        wrapped = self.GOOD if isinstance(self.GOOD, dict) else dict({"data": self.GOOD}, **self.WRAP_EXTRA)
        for body in (self.GOOD, enriched(self.GOOD), json.dumps(self.GOOD), {"response": wrapped}):
            with self.subTest(body=str(body)[:40]):
                self.assertEqual(self.verdict(self.t.transform(body)), self.GOOD_VALUE)

    def test_the_metadata_names_the_check(self):
        out = self.t.transform(self.GOOD)
        self.assertEqual(out["additionalInfo"]["metadata"]["transformationId"], self.KEY)

    # --- the wording follows the real cause; the verdict never changes ---
    RESOURCE = None

    def wording(self, out):
        evaluation = out["additionalInfo"]["evaluation"]
        return evaluation["failReasons"], evaluation["recommendations"]

    def assert_cause(self, body, fail, rec):
        out = self.t.transform(body)
        self.assertIsNone(self.verdict(out))
        self.assertEqual(out["additionalInfo"]["dataCollection"]["status"], "error")
        self.assertEqual(self.wording(out), ([fail], [rec]))
        self.assertEqual(out["additionalInfo"]["evaluation"]["additionalFindings"], [])
        return out

    def test_a_refused_request_points_to_the_api_key(self):
        rec = "Check that the DNSFilter API key is valid and can read the organisation's " + self.RESOURCE + "."
        for body in ({"error": "Not Authorized"}, {"errors": [{"detail": "forbidden"}]}, {"error": "HTTP 403"},
                     {"message": "401 Unauthorized"}, json.dumps({"error": "Not Authorized"}),
                     {"error": "You do not belong to any active organizations"}, {"error": "Invalid API key"},
                     {"error": "token expired: expired token"}, {"message": "Authentication failed"}, {"error": "Access denied"},
                     {"error": "403"}, {"error": "HTTP 401"}, "<html>403 Forbidden</html>", json.dumps("401 Unauthorized"),
                     {"error": "Permission denied"}):
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, AUTH_FAIL, rec)
                self.assertNotIn("again later", all_text(out))

    def test_a_transient_failure_is_the_only_cause_that_says_to_run_it_again(self):
        for body in ({"message": "Rate limit exceeded"}, {"error": "429 Too Many Requests"}, {"error": "request timeout"},
                     "<html>429</html>", "{not json", json.dumps("<html>bad gateway</html>"), "", b"\xff\xfe",
                     {"error": "HTTP 503 Service Unavailable"}, {"error": "Internal Server Error"}, {"message": "Bad gateway"},
                     {"error": "Gateway Time-out"}, {"error": "Requests are throttled"}, {"error": "status 502"},
                     {"message": "Rate limited"}, {"error": "429"}):
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, TRANSIENT_FAIL, TRANSIENT_REC)
                self.assertNotIn("API key", all_text(out))

    def test_an_unknown_organisation_points_to_the_connection_setting(self):
        fail = "DNSFilter could not find the organisation ID set on this connection"
        rec = ("Check that the organisation ID on the DNSFilter connection is your own DNSFilter organisation ID "
               "(an MSP enters its own organisation, not a client's).")
        for body in ({"errors": [{"status": "404", "detail": "Unable to find the object"}]}, {"error": "Unable to find the object"},
                     {"error": "404 Not Found"}, {"message": "Organization not found"}):
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, fail, rec)
                for word in ("again later", "API key", "permission"):
                    self.assertNotIn(word, all_text(out))

    def test_an_error_body_with_no_recognised_cause_is_not_called_an_unexpected_format(self):
        """A bare number or timestamp inside an error text, or text with no known mark, must not read as a refusal or
        a timeout; it also must not say no action is needed."""
        rec = "If this persists, check the DNSFilter connection settings or contact Spektrum support."
        for body in ({"error": "Organization 401"}, {"message": "failed at 2026-01-01T00:00:12.429+00:00"},
                     {"error": "Something odd happened"}, {"errors": [{"detail": "Unknown trouble"}]}, {"error": "Organization 503 is busy"}):
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, "DNSFilter returned an error for this request", rec)
                self.assertNotIn("No action is needed", all_text(out))
                self.assertNotIn("again later", all_text(out))

    def test_a_missing_object_wins_over_a_refusal_and_over_other_marks(self):
        fail = "DNSFilter could not find the organisation ID set on this connection"
        rec = ("Check that the organisation ID on the DNSFilter connection is your own DNSFilter organisation ID "
               "(an MSP enters its own organisation, not a client's).")
        for body in ({"error": "Forbidden: organization not found"}, {"error": "403 Forbidden, unable to find the object"},
                     {"error": "Couldn't find organization"}, {"error": "HTTP 404"}, {"error": "404"},
                     {"errors": [{"status": "404", "detail": "Unable to find the object"}]}):
            with self.subTest(body=str(body)[:40]):
                self.assert_cause(body, fail, rec)

    def test_wrapped_error_bodies_are_classified_on_the_value_the_check_reads(self):
        key = getattr(self, "WRAP", "policies")
        rec_auth = "Check that the DNSFilter API key is valid and can read the organisation's " + self.RESOURCE + "."
        self.assert_cause({key: {"error": "Not Authorized"}}, AUTH_FAIL, rec_auth)
        self.assert_cause({key: {"error": "429 Too Many Requests"}}, TRANSIENT_FAIL, TRANSIENT_REC)
        self.assert_cause({key: {"error": "HTTP 504 Gateway Timeout"}}, TRANSIENT_FAIL, TRANSIENT_REC)
        self.assert_cause({key: "<html>502 Bad Gateway</html>"}, TRANSIENT_FAIL, TRANSIENT_REC)
        self.assert_cause({"data": "403 Forbidden"}, AUTH_FAIL, rec_auth)

    def test_a_long_vendor_text_is_classified_in_full_but_shown_cut(self):
        body = {"error": "x" * 250 + " 403 Forbidden"}
        out = self.assert_cause(body, AUTH_FAIL, "Check that the DNSFilter API key is valid and can read the organisation's "
                                + self.RESOURCE + ".")
        self.assertNotIn("Forbidden", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_only_the_json_parse_step_is_a_transient_page(self):
        """Valid JSON that is not an object is judged on its text; a parse failure with no mark is a transient page."""
        self.assert_cause("{not json", TRANSIENT_FAIL, TRANSIENT_REC)
        self.assert_cause(json.dumps("hello"), TRANSIENT_FAIL, TRANSIENT_REC)

    def test_an_unexpected_shape_says_no_action_is_needed(self):
        bodies = [{"hello": "world"}, {}, None, 7, {"data": {"id": 1}}, ["garbage"],
                  enriched(self.GOOD, status="failed")]
        if self.RESOURCE != "policies":
            bodies.append([])  # an empty list is a valid, empty policy list, but not a valid settings or counts body
        for body in bodies:
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, FORMAT_FAIL, FORMAT_REC)
                for word in RERUN_WORDS:
                    self.assertNotIn(word, all_text(out))


class PolicyChecks(Base):
    WRAP_EXTRA = {"links": {"self": "https://api.example.invalid/v1/policies", "next": None}}

    # --- cause-specific wording for the policy checks ---
    RESOURCE = "policies"
    CATEGORIES = None
    OWN = None

    def own_rec(self):
        return "Create a DNSFilter policy of your own that blocks " + self.CATEGORIES + " and attach it to your networks and roaming clients."

    def test_an_empty_policy_list_says_there_is_nothing_to_evaluate(self):
        for body in ([], raw(), enriched([])):
            with self.subTest(body=body):
                out = self.assert_cause(body, "DNSFilter returned no policies for this organisation, so there is nothing to evaluate",
                                        self.own_rec())
                for word in RERUN_WORDS:
                    self.assertNotIn(word, all_text(out))

    def test_only_deleted_or_unattached_shared_policies_says_exactly_that(self):
        fail = ("Every DNSFilter policy returned is either deleted or an unattached shared policy, so there is nothing to evaluate "
                "for this organisation")
        for body in ([policy(1, FULL, deleted_at="2026-01-01T00:00:00Z")], [shared(1, FULL, in_use=False)],
                     [shared(1, [], in_use=False), policy(2, [], deleted_at="2026-01-01T00:00:00Z")]):
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, fail, self.own_rec())
                for word in RERUN_WORDS:
                    self.assertNotIn(word, all_text(out))

    def test_only_shared_policies_apply_says_they_cannot_be_tied_to_the_organisation(self):
        fail = ("The only DNSFilter policies that apply are shared DNSFilter policies, which cannot be tied to this organisation, "
                "so this is not evaluated")
        out = self.assert_cause([shared(1, FULL)], fail, self.own_rec())
        for word in RERUN_WORDS:
            self.assertNotIn(word, all_text(out))

    def test_a_failing_attached_shared_policy_is_worded_as_a_shared_policy_problem(self):
        out = self.assert_cause([policy(1, FULL), shared(2, [])],
                                "A shared DNSFilter policy that applies does not meet the bar, and shared policies cannot be tied to this "
                                "organisation, so this is not evaluated",
                                "Replace the shared DNSFilter policy on the networks and roaming clients that use it with a policy of your own "
                                "that blocks " + self.CATEGORIES + ".")
        for word in RERUN_WORDS:
            self.assertNotIn(word, all_text(out))

    def test_a_cut_off_list_says_no_change_is_needed(self):
        more = {"data": [policy(1, FULL)], "links": {"next": "https://api.example.invalid/v1/policies?page%5Bnumber%5D=2"}}
        for body in (more, paged(raw(policy(1, FULL)), truncated=True), {"data": [policy(1, FULL)], "meta": {"total_pages": 3}}):
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, PARTIAL_FAIL, PARTIAL_REC)
                for word in ("API key", "permission", "again later"):
                    self.assertNotIn(word, all_text(out))

    def test_policies_of_more_than_one_organisation_say_so(self):
        out = self.assert_cause([policy(1, FULL, org=4242), policy(2, FULL, org=4343)], MULTI_FAIL, MULTI_REC)
        self.assertNotIn("again later", all_text(out))

    def test_an_unreadable_policy_is_an_unexpected_format(self):
        odd = policy(1, FULL)
        odd["attributes"]["blacklist_categories"] = "not a list"
        odd["attributes"]["disable_iwf_blocking"] = "maybe"
        self.assert_cause([odd], FORMAT_FAIL, FORMAT_REC)

    def test_a_policy_named_like_an_error_text_keeps_its_verdict_and_text(self):
        name = "timeout 403 forbidden 404 429"
        out = self.t.transform([policy(1, [], name=name)])
        self.assertIs(self.verdict(out), False)
        self.assertIn(name, reasons(out))
        self.assertEqual(out["additionalInfo"]["dataCollection"]["status"], "success")
        ok = self.t.transform([policy(1, FULL, name=name)])
        self.assertIs(self.verdict(ok), True)

    def test_a_failing_policy_keeps_its_false_verdict_and_reasons(self):
        out = self.t.transform([policy(1, [], name="Policy Alpha")])
        self.assertIs(self.verdict(out), False)
        self.assertIn("Policy Alpha", reasons(out))
        for word in ("API key", "again later"):
            self.assertNotIn(word, all_text(out))

    def test_an_empty_policy_list_is_not_measured(self):
        for body in ([], raw(), enriched([])):
            with self.subTest(body=body):
                self.not_measured(self.t.transform(body))

    def test_only_deleted_or_unattached_shared_policies_is_not_measured(self):
        self.not_measured(self.t.transform([policy(1, FULL, deleted_at="2026-01-01T00:00:00Z")]))
        self.not_measured(self.t.transform([shared(1, FULL, in_use=False)]))
        self.not_measured(self.t.transform([shared(1, [], in_use=False), policy(2, [], deleted_at="2026-01-01T00:00:00Z")]))

    def test_a_shared_policy_from_another_org_is_not_a_second_organization(self):
        """include_global_policies=true returns the vendor's shared policy, owned by a different org id."""
        out = self.t.transform([policy(1, FULL), shared(2, FULL, in_use=False)])
        self.measured(out)
        self.assertIs(self.verdict(out), True)

    def test_a_policy_without_a_readable_shape_never_passes(self):
        self.not_measured(self.t.transform([policy(1, FULL), shared(2, None)]))

    def test_records_from_another_organization_are_never_aggregated(self):
        """A server-side filter that is ignored returns every client's policies: refuse, do not average."""
        out = self.t.transform([policy(1, FULL, org=4242), policy(2, [], org=9999)])
        self.not_measured(out)
        self.assertIn("organizations", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_a_policy_with_no_attributes_blocks_a_true(self):
        self.not_measured(self.t.transform([policy(1, FULL), "garbage"]))

    def test_a_deleted_policy_does_not_count(self):
        out = self.t.transform([policy(1, [], deleted_at="2026-01-01T00:00:00Z"), policy(2, FULL)])
        self.assertIs(self.verdict(out), True)
        self.assertEqual(out["additionalInfo"]["transformation"]["inputSummary"]["deletedPolicies"], 1)

    def test_string_category_ids_are_read(self):
        out = self.t.transform([policy(1, [str(i) for i in FULL])])
        self.assertIs(self.verdict(out), True)

    def test_odd_category_lists_are_not_believed(self):
        for categories in ("many", [True, False], [IWF, "x"], None):
            with self.subTest(categories=categories):
                self.not_measured(self.t.transform([policy(1, categories)]))



    # --- completeness: policies arrive as one page of up to 1500 ---
    def test_a_policy_list_with_more_pages_is_not_measured(self):
        """links.next (or an equivalent marker) means a policy on another page could fail, so nothing is judged,
        not even when the page read looks fine or already contains a failing policy."""
        more = {"data": [policy(1, FULL)], "links": {"self": "https://api.example.invalid/v1/policies",
                                                     "next": "https://api.example.invalid/v1/policies?page%5Bnumber%5D=2"}}
        failing_page = {"data": [policy(1, [])], "links": dict(more["links"])}
        for body in (more, enriched(more), json.dumps(more), failing_page, {"response": more}, {"policies": more},
                     enriched({"policies": more}), {"policies": failing_page},
                     {"data": [policy(1, FULL)], "meta": {"next_page": 2}},
                     {"data": [policy(1, FULL)], "meta": {"total_pages": 3}}):
            with self.subTest(body=str(body)[:50]):
                out = self.t.transform(body)
                self.not_measured(out)
                self.assertIn("only part of the policy list", out["additionalInfo"]["dataCollection"]["errors"][0])
                self.assertEqual(out["additionalInfo"]["evaluation"]["failReasons"], [PARTIAL_FAIL])
                self.assertEqual(out["additionalInfo"]["evaluation"]["recommendations"], [PARTIAL_REC])

    def test_a_full_page_is_not_proof_of_completeness(self):
        """Token-Service hands over the bare list (no links), so a list as long as the page size is the marker."""
        full = [policy(i, FULL, name="Synthetic " + str(i)) for i in range(1500)]
        out = self.t.transform(full)
        self.not_measured(out)
        self.assertIn("full page", out["additionalInfo"]["dataCollection"]["errors"][0])
        self.assertIsNone(self.verdict(self.t.transform([policy(1, [])] + full[:1499])))
        under = self.t.transform(full[:1499])
        self.measured(under)
        self.assertIs(self.verdict(under), True)

    def test_the_workflow_output_key_wrapper_is_read(self):
        """The definition stores the body under `policies`; Token-Service leaves that wrapper (and `links`) alone."""
        good = paged(raw(policy(1, FULL)))
        for body in (good, enriched(good), json.dumps(good)):
            self.assertIs(self.verdict(self.t.transform(body)), self.GOOD_VALUE)
        self.not_measured(self.t.transform(paged({"error": "Not Authorized"})))
        self.not_measured(self.t.transform(paged(raw())))

    def test_a_truncated_paging_report_is_not_measured(self):
        """maxPages reached or a next link the engine would not follow: the merge clears links.next, so the report is
        the signal. Not even a failing policy on the pages that were read is judged."""
        for items in ([policy(1, FULL)], [policy(1, [])]):
            for body in (paged(raw(*items), truncated=True), enriched(paged(raw(*items), truncated=True)),
                         json.dumps(paged(raw(*items), truncated=True)),
                         {"policies": raw(*items), "paginationTruncated": True}):
                with self.subTest(body=str(body)[:50]):
                    out = self.t.transform(body)
                    self.not_measured(out)
                    self.assertIn("only part of the policy list", out["additionalInfo"]["dataCollection"]["errors"][0])
                    self.assertIn("paging report", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_a_complete_paging_report_is_measured(self):
        """Pages merged by the engine (here 1,600 policies, more than one 1500 page) with the report False are complete."""
        many = [policy(i, FULL, name="Synthetic " + str(i)) for i in range(1600)]
        out = self.t.transform(paged({"data": many, "links": {"self": "x", "next": None}}))
        self.measured(out)
        self.assertIs(self.verdict(out), self.GOOD_VALUE)
        failing = self.t.transform(paged({"data": [policy(1, [], name="Loose")] + many[:5], "links": {"next": None}}))
        self.measured(failing)
        self.assertIsNot(self.verdict(failing), self.GOOD_VALUE)

    def test_the_workflow_shape_without_a_paging_report_is_not_measured(self):
        """No report (an older build, or reportPagination off) cannot show the list is whole, links or not."""
        for body in (paged(raw(policy(1, FULL)), report=False),
                     {"policies": {"data": [policy(1, FULL)]}, "paginationStats": {}},
                     {"policies": {"data": [policy(1, FULL)]}, "paginationStats": {"policies": {}}},
                     {"policies": {"data": [policy(1, FULL)]}, "paginationStats": {"other": {"paginationTruncated": False}}}):
            with self.subTest(body=str(body)[:60]):
                out = self.t.transform(body)
                self.not_measured(out)
                self.assertIn("no paging report", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_a_complete_report_does_not_need_links_but_a_raw_body_does(self):
        """Workflow shape: the report is the proof. Raw JSON:API body (no report): a missing links object is not complete."""
        self.assertIs(self.verdict(self.t.transform(paged({"data": [policy(1, FULL)]}))), self.GOOD_VALUE)
        for body in ({"data": [policy(1, FULL)]}, {"data": [policy(1, FULL)], "meta": {"x": 1}},
                     {"response": {"data": [policy(1, FULL)]}}, {"policies": [policy(1, FULL)]}):
            with self.subTest(body=str(body)[:50]):
                out = self.t.transform(body)
                self.not_measured(out)
                self.assertIn("links", out["additionalInfo"]["dataCollection"]["errors"][0] + " no links")
        with_links = {"data": [policy(1, FULL)], "links": {"self": "x"}}
        self.assertIs(self.verdict(self.t.transform(with_links)), self.GOOD_VALUE)

    def test_a_last_page_link_without_next_is_complete(self):
        body = {"data": [policy(1, FULL)], "links": {"self": "x", "first": "x", "prev": None, "next": None, "last": "x"}}
        self.assertIs(self.verdict(self.t.transform(body)), True)


class CsamTests(PolicyChecks):
    KEY = "isCSAMFilteringEnforced"
    FILE = "iscsamfilteringenforced.py"
    CATEGORIES = "the Internet Watch Foundation (IWF) and Arachnid categories"
    GOOD = [policy(1, FULL)]
    GOOD_VALUE = True

    def test_a_shared_policy_with_an_unknown_non_empty_relationship_is_not_left_out_as_unattached(self):
        """A failing shared policy that looks unattached is left out; an unrecognised relationship with members
        means it might be attached, so the check is not measured instead of passing around it."""
        odd = shared(2, [], in_use=False)
        odd["relationships"]["roaming_groups"] = {"data": [{"id": "5", "type": "roaming_groups"}]}
        self.not_measured(self.t.transform([policy(1, FULL), odd]))
        self.assertIs(self.verdict(self.t.transform([policy(1, FULL), shared(3, [], in_use=False)])), True)


    def test_the_fail_reason_names_each_failing_policy_and_what_it_lacks(self):
        body = [policy(1, FULL, name="Policy Alpha"), policy(2, [MALWARE], name="Policy Bravo"),
                policy(3, [IWF] + FULL, name="Policy Charlie", disable_iwf=True),
                policy(4, [ARACHNID], name="Policy Delta", in_use=False)]
        out = self.t.transform(body)
        self.assertIs(self.verdict(out), False)
        text = reasons(out)
        self.assertIn("3 of 4 live DNSFilter policies", text)
        self.assertIn("Policy Bravo (does not block IWF; does not block Arachnid)", text)
        self.assertIn("Policy Charlie (IWF blocking is switched off (disable_iwf_blocking))", text)
        self.assertIn("Policy Delta (does not block IWF)", text)
        self.assertNotIn("Policy Alpha (", text)
        recommendations = " | ".join(out["additionalInfo"]["evaluation"]["recommendations"])
        self.assertIn("open policy 'Policy Bravo' and block the IWF category and block the Arachnid category", recommendations)
        self.assertIn("turn IWF blocking back on", recommendations)
        findings = " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"])
        self.assertIn("Policy 'Policy Bravo' is attached to 1 networks", findings)
        self.assertIn("1 policies already enforce", findings)
        summary = out["additionalInfo"]["transformation"]["inputSummary"]
        self.assertEqual(summary["failingPolicies"], ["Policy Bravo", "Policy Charlie", "Policy Delta"])

    def test_the_pass_reason_names_the_policies(self):
        out = self.t.transform([policy(1, FULL, name="Policy Alpha"), policy(2, FULL, name="Policy Bravo")])
        self.assertIn("Policy Alpha", reasons(out, "passReasons"))
        self.assertIn("Policy Bravo", reasons(out, "passReasons"))
        self.assertIn("Policies checked", " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"]))

    def test_a_long_failing_list_is_capped_with_a_count(self):
        out = self.t.transform([policy(i, [], name="Policy " + str(i)) for i in range(9)])
        self.assertIn("and 4 more", reasons(out))
        self.assertEqual(len(out["additionalInfo"]["evaluation"]["recommendations"]), 6)

    def test_every_policy_blocking_both_lists_passes(self):
        out = self.t.transform([policy(1, FULL), policy(2, [IWF, ARACHNID], in_use=False)])
        self.measured(out)
        self.assertIs(self.verdict(out), True)
        self.assertEqual(out["transformedResponse"]["policiesEnforcing"], 2)
        self.assertTrue(out["additionalInfo"]["evaluation"]["passReasons"])

    def test_a_policy_missing_one_list_fails(self):
        for categories in ([IWF], [ARACHNID], [], [MALWARE]):
            with self.subTest(categories=categories):
                out = self.t.transform([policy(1, FULL), policy(2, categories, name="Loose")])
                self.measured(out)
                self.assertIs(self.verdict(out), False)
                self.assertIn("Loose", out["additionalInfo"]["evaluation"]["failReasons"][0])
                self.assertTrue(out["additionalInfo"]["evaluation"]["recommendations"])

    def test_iwf_blocking_switched_off_fails(self):
        self.assertIs(self.verdict(self.t.transform([policy(1, FULL, disable_iwf=True)])), False)

    def test_an_allow_list_only_policy_counts_as_enforcing(self):
        self.assertIs(self.verdict(self.t.transform([policy(1, [], allow_list_only=True)])), True)

    def test_an_unattached_policy_is_still_judged(self):
        self.assertIs(self.verdict(self.t.transform([policy(1, [], in_use=False)])), False)

    def test_a_definite_failure_is_not_hidden_by_an_unreadable_policy(self):
        bad = policy(2, FULL)
        del bad["attributes"]["blacklist_categories"]
        self.assertIs(self.verdict(self.t.transform([policy(1, [], name="Loose"), bad])), False)

    def test_an_unreadable_iwf_setting_is_not_measured(self):
        bad = policy(1, FULL)
        del bad["attributes"]["disable_iwf_blocking"]
        self.not_measured(self.t.transform([bad]))

    def test_a_shared_policy_with_iwf_off_beside_a_passing_local_one_is_not_measured(self):
        """The reviewer's case: never True from a mixed local + shared list."""
        for categories, kw in (([IWF, ARACHNID], {"disable_iwf": True}), ([IWF], {}), ([], {})):
            with self.subTest(categories=categories, kw=kw):
                out = self.t.transform([policy(1, FULL), shared(2, categories, **kw)])
                self.not_measured(out)
        self.assertIs(self.verdict(self.t.transform([policy(1, FULL), shared(2, FULL)])), True)
        self.assertIs(self.verdict(self.t.transform([policy(1, FULL), shared(2, [], in_use=False)])), True)

    def test_a_passing_shared_policy_is_never_the_basis_for_true(self):
        """Case B: no policy of the organization's own, one passing attached shared policy."""
        out = self.t.transform([shared(1, FULL)])
        self.not_measured(out)
        self.assertIn("shared", out["additionalInfo"]["dataCollection"]["errors"][0])
        out = self.t.transform([shared(1, FULL), policy(2, FULL, deleted_at="2026-01-01T00:00:00Z")])
        self.not_measured(out)

    def test_the_output_contract(self):
        out = self.t.transform(self.GOOD)
        self.assertEqual(set(out["transformedResponse"]), {self.KEY, "totalPolicies", "policiesEnforcing"})


class ThreatTests(PolicyChecks):
    KEY = "isThreatCategoryFilteringEnabled"
    FILE = "isthreatcategoryfilteringenabled.py"
    CATEGORIES = "the Malware, Phishing and Botnet categories"
    GOOD = [policy(1, FULL)]
    GOOD_VALUE = True

    def test_every_policy_in_use_blocking_the_core_threats_passes(self):
        out = self.t.transform([policy(1, [MALWARE, PHISHING, BOTNET]), policy(2, FULL)])
        self.measured(out)
        self.assertIs(self.verdict(out), True)
        self.assertEqual(out["transformedResponse"]["policiesInUse"], 2)
        self.assertEqual(out["transformedResponse"]["policiesBlockingThreats"], 2)

    def test_an_unattached_open_policy_is_not_judged(self):
        out = self.t.transform([policy(1, FULL), policy(2, [], in_use=False, name="Scratch")])
        self.assertIs(self.verdict(out), True)
        self.assertEqual(out["transformedResponse"]["policiesInUse"], 1)

    def test_a_policy_in_use_missing_a_threat_category_fails(self):
        for missing in (MALWARE, PHISHING, BOTNET):
            with self.subTest(missing=missing):
                categories = [c for c in FULL if c != missing]
                out = self.t.transform([policy(1, FULL), policy(2, categories, name="Gap")])
                self.measured(out)
                self.assertIs(self.verdict(out), False)
                self.assertIn("Gap", out["additionalInfo"]["evaluation"]["failReasons"][0])

    def test_csam_lists_alone_do_not_pass(self):
        self.assertIs(self.verdict(self.t.transform([policy(1, [IWF, ARACHNID])])), False)

    def test_no_policy_in_use_fails_and_says_so(self):
        out = self.t.transform([policy(1, FULL, in_use=False)])
        self.measured(out)
        self.assertIs(self.verdict(out), False)
        self.assertIn("no policy filters", out["additionalInfo"]["evaluation"]["failReasons"][0])

    def test_an_allow_list_only_policy_in_use_passes(self):
        self.assertIs(self.verdict(self.t.transform([policy(1, [], allow_list_only=True)])), True)

    def test_a_policy_that_does_not_say_what_it_is_attached_to_is_not_measured(self):
        """No relationships object: not judged, not assumed in use, never a False."""
        self.not_measured(self.t.transform([policy(1, [], relationships=False)]))
        bare = {"id": "1", "type": "policies", "attributes": {"name": "Bare", "blacklist_categories": []}}
        self.not_measured(self.t.transform([bare]))
        self.not_measured(self.t.transform([policy(1, FULL), policy(2, FULL, relationships=False)]))

    def test_a_policy_ip_alone_puts_a_policy_in_use(self):
        """A policy whose only assignment is policy_ip_id was skipped as unattached: a false pass."""
        out = self.t.transform([policy(1, FULL), policy(2, [], in_use=False, ip=5, name="IP only")])
        self.measured(out)
        self.assertIs(self.verdict(out), False)
        self.assertIn("IP only", out["additionalInfo"]["evaluation"]["failReasons"][0])
        self.assertEqual(out["transformedResponse"]["policiesInUse"], 2)
        out = self.t.transform([policy(1, FULL), policy(2, [], in_use=False, ip=None)])
        self.assertIs(self.verdict(out), True)

    def test_a_shared_policy_attached_and_failing_is_not_measured_never_true(self):
        """The reviewer's case: a local policy passes, an attached shared policy lacks the categories. The shared
        policy's relationships can list other organizations' networks, so it is neither True nor this org's False."""
        out = self.t.transform([policy(1, FULL), shared(2, [MALWARE])])
        self.not_measured(out)
        self.assertIn("shared policy", out["additionalInfo"]["dataCollection"]["errors"][0])
        self.not_measured(self.t.transform([policy(1, FULL), shared(2, [], in_use=False, ip=3)]))
        self.not_measured(self.t.transform([policy(1, FULL), shared(2, [], relationships=False)]))

    def test_a_shared_policy_that_passes_never_counts_and_an_unattached_failing_one_is_left_out(self):
        out = self.t.transform([policy(1, FULL), shared(2, FULL)])
        self.assertIs(self.verdict(out), True)
        self.assertEqual(out["transformedResponse"]["policiesInUse"], 1)
        self.assertEqual(out["transformedResponse"]["policiesBlockingThreats"], 1)
        out = self.t.transform([policy(1, FULL), shared(2, [], in_use=False)])
        self.assertIs(self.verdict(out), True)
        self.assertEqual(out["transformedResponse"]["policiesInUse"], 1)

    def test_a_failing_own_policy_is_false_even_beside_a_shared_one(self):
        out = self.t.transform([policy(1, [], name="Loose"), shared(2, [])])
        self.assertIs(self.verdict(out), False)

    def test_a_passing_attached_shared_policy_is_never_the_basis_for_true(self):
        """Case A: own policies all unattached, one passing shared policy attached. Case B: no own policy at all."""
        out = self.t.transform([policy(1, [], in_use=False), shared(2, FULL)])
        self.not_measured(out)
        self.assertIn("shared policy", out["additionalInfo"]["dataCollection"]["errors"][0])
        self.not_measured(self.t.transform([shared(1, FULL)]))
        self.not_measured(self.t.transform([shared(1, FULL, ip=4, in_use=False)]))
        self.not_measured(self.t.transform([policy(1, FULL, deleted_at="2026-01-01T00:00:00Z"), shared(2, FULL)]))

    def test_no_attached_policy_at_all_is_still_false(self):
        self.assertIs(self.verdict(self.t.transform([policy(1, FULL, in_use=False), shared(2, FULL, in_use=False)])), False)

    def test_policy_ip_and_clientless_count_never_show_a_policy_is_unattached(self):
        """Realistic records always carry policy_ip_id and clientless_count; without relationships they say nothing."""
        own_bare = policy(1, [], relationships=False)
        own_bare["attributes"].update({"policy_ip_id": None, "clientless_count": 0})
        self.not_measured(self.t.transform([own_bare]))
        shared_bare = shared(2, [], relationships=False)
        shared_bare["attributes"].update({"policy_ip_id": None, "clientless_count": 0})
        self.not_measured(self.t.transform([policy(1, FULL), shared_bare]))
        # a positive attachment still counts without relationships
        clientless = policy(3, [], relationships=False, name="Clientless")
        clientless["attributes"].update({"policy_ip_id": None, "clientless_count": 2})
        self.assertIs(self.verdict(self.t.transform([policy(1, FULL), clientless])), False)
        by_ip = policy(4, [], relationships=False, name="ByIp")
        by_ip["attributes"].update({"policy_ip_id": 9, "clientless_count": 0})
        self.assertIs(self.verdict(self.t.transform([policy(1, FULL), by_ip])), False)

    def test_links_only_relationships_are_unknown_not_unattached(self):
        """JSON:API links-only form (no `data` list) says nothing about attachment: not measured, never False/True."""
        def links_only(p):
            p["relationships"] = {k: {"links": {"related": "https://api.example.invalid/x"}}
                                  for k in ("networks", "mac_addresses", "scheduled_policies", "network_subnets",
                                            "user_agents", "agent_local_users", "collections")}
            return p
        self.not_measured(self.t.transform([links_only(policy(1, FULL))]))
        self.not_measured(self.t.transform([policy(1, FULL), links_only(shared(2, [], in_use=False))]))
        # a positive attachment still counts
        by_ip = links_only(policy(3, [], name="ByIp"))
        by_ip["attributes"]["policy_ip_id"] = 9
        self.assertIs(self.verdict(self.t.transform([policy(1, FULL), by_ip])), False)

    def test_an_unknown_non_empty_relationship_is_not_read_as_unattached(self):
        """A relationship this check does not know could be an attachment: never False/True around it (fail safe)."""
        def with_extra(p, extra):
            p["relationships"].update(extra)
            return p
        for extra in ({"roaming_groups": {"data": [{"id": "5", "type": "roaming_groups"}]}},
                      {"sites": {"data": {"id": "5", "type": "sites"}}}):
            with self.subTest(extra=str(extra)):
                self.not_measured(self.t.transform([with_extra(policy(1, FULL, in_use=False), extra)]))
                self.not_measured(self.t.transform([policy(2, FULL), with_extra(policy(1, [], in_use=False), extra)]))
        # empty unknown relationships say nothing, and a known attachment still counts
        quiet = with_extra(policy(1, [], in_use=False), {"roaming_groups": {"data": []}, "sites": {"data": None}})
        self.assertIs(self.verdict(self.t.transform([policy(2, FULL), quiet])), self.GOOD_VALUE)
        attached = with_extra(policy(3, FULL, in_use=True), {"roaming_groups": {"data": [{"id": "5"}]}})
        self.assertIs(self.verdict(self.t.transform([attached])), self.GOOD_VALUE)

    def test_clientless_deployments_count_as_in_use(self):
        p = policy(1, [], in_use=False)
        p["attributes"]["clientless_count"] = 3
        self.assertIs(self.verdict(self.t.transform([p])), False)

    def test_a_definite_failure_is_not_hidden_by_an_unreadable_policy(self):
        bad = policy(2, FULL)
        del bad["attributes"]["blacklist_categories"]
        self.assertIs(self.verdict(self.t.transform([policy(1, [], name="Loose"), bad])), False)

    def test_the_output_contract(self):
        out = self.t.transform(self.GOOD)
        self.assertEqual(set(out["transformedResponse"]),
                         {self.KEY, "totalPolicies", "policiesInUse", "policiesBlockingThreats"})



    def test_the_fail_reason_names_each_failing_policy_and_its_missing_categories(self):
        body = [policy(1, FULL, name="Policy Alpha"), policy(2, [MALWARE], name="Policy Bravo"),
                policy(3, [PHISHING, BOTNET], name="Policy Charlie"), policy(4, [], name="Policy Idle", in_use=False)]
        out = self.t.transform(body)
        self.assertIs(self.verdict(out), False)
        text = reasons(out)
        self.assertIn("2 of 3 DNSFilter policies in use", text)
        self.assertIn("Policy Bravo (does not block Phishing, Botnet)", text)
        self.assertIn("Policy Charlie (does not block Malware)", text)
        self.assertNotIn("Policy Idle (", text)
        recommendations = " | ".join(out["additionalInfo"]["evaluation"]["recommendations"])
        self.assertIn("open policy 'Policy Bravo' and block Phishing, Botnet", recommendations)
        findings = " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"])
        self.assertIn("Policy 'Policy Bravo' is attached to 1 networks and does not block Phishing, Botnet", findings)
        self.assertIn("1 policies are attached to nothing and were not judged: Policy Idle", findings)
        self.assertIn("1 policies in use already block all three: Policy Alpha", findings)
        summary = out["additionalInfo"]["transformation"]["inputSummary"]
        self.assertEqual(summary["missingCategoryCounts"], {"Phishing": 1, "Botnet": 1, "Malware": 1})

    def test_the_pass_reason_names_the_policies_in_use(self):
        out = self.t.transform([policy(1, FULL, name="Policy Alpha"), policy(2, [], name="Policy Idle", in_use=False)])
        self.assertIn("Policy Alpha", reasons(out, "passReasons"))
        self.assertIn("Policy Idle", " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"]))

    def test_nothing_attached_names_the_idle_policies(self):
        out = self.t.transform([policy(1, FULL, name="Policy Idle", in_use=False)])
        self.assertIs(self.verdict(out), False)
        self.assertIn("Policy Idle", reasons(out))
        self.assertIn("Policy Idle", " | ".join(out["additionalInfo"]["evaluation"]["recommendations"]))


class AgentGuidance:
    """The optional roaming client list (workflow key `agents`) only adds guidance: it never changes a value, a verdict
    reason or the data-collection status, whatever it holds."""
    WRAP = None  # the workflow output key that holds the check's own body next to `agents`

    def wrapped(self, base, agents):
        return {self.WRAP: base, "agents": agents}

    ODD_AGENTS = (None, "garbage", 7, [], {}, {"error": "Not Authorized"}, {"errors": [{"detail": "forbidden"}]},
                  [None, 3, "x"], {"data": "nope"}, {"data": [None, 5, {"attributes": None}]},
                  {"data": [{"attributes": {"status": "active", "agent_version": 5, "agent_state": 3, "agent_type": None,
                                            "device_setting": "x"}}]},
                  agents_body(agent("protected", version="not.a.version")),
                  agents_body(agent("unprotected", kind="windows", version="9" * 400)),
                  agents_body(agent("bypassed"), more=True),
                  {"data": [agent() for i in range(1500)], "links": {"next": None}})

    def test_no_agent_list_can_change_a_value_or_block_one(self):
        for base in self.BASES:
            plain = self.t.transform(self.plain(base))
            for agents in self.ODD_AGENTS + (agents_body(agent("unprotected"), agent(version="1.0.0"), agent(auto=False)),
                                             agents_body()):
                with self.subTest(base=str(base)[:30], agents=str(agents)[:40]):
                    out = self.t.transform(self.wrapped(base, agents))
                    self.assertEqual(out["transformedResponse"], plain["transformedResponse"])
                    for field in ("passReasons", "failReasons"):
                        self.assertEqual(out["additionalInfo"]["evaluation"][field], plain["additionalInfo"]["evaluation"][field])
                    self.assertEqual(out["additionalInfo"]["dataCollection"], plain["additionalInfo"]["dataCollection"])
                    self.assertEqual(out["additionalInfo"]["transformation"]["errors"], [])

    def test_an_absent_agent_list_reads_the_same_as_the_plain_body(self):
        for base in self.BASES:
            self.assertEqual(self.t.transform({self.WRAP: base})["transformedResponse"],
                             self.t.transform(self.plain(base))["transformedResponse"])

    def test_agents_without_the_check_body_prove_nothing(self):
        self.not_measured(self.t.transform({"agents": agents_body(agent())}))
        self.not_measured(self.t.transform({self.WRAP: {"error": "Not Authorized"}, "agents": agents_body(agent())}))


class AutoUpdateTests(AgentGuidance, Base, unittest.TestCase):
    KEY = "isRoamingClientAutoUpdateEnabled"
    FILE = "isroamingclientautoupdateenabled.py"
    GOOD = settings(True)
    GOOD_VALUE = True
    WRAP = "settings"
    BASES = (settings(True), settings(False), settings(True) + settings(False), [], {"error": "x"})

    def plain(self, base):
        return base

    RESOURCE = "settings"

    def test_more_than_one_settings_record_says_more_than_one_organisation(self):
        for body in (settings(True) + settings(False, org=5), settings(True) + settings(True)):
            with self.subTest(body=str(body)[:40]):
                self.assert_cause(body, MULTI_FAIL, MULTI_REC)

    def test_a_missing_or_non_boolean_setting_is_an_unexpected_format(self):
        for body in ([], [{"id": 1}], [{"id": 1, "user_agents_auto_update": "yes"}], [{"id": 1, "user_agents_auto_update": None}]):
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, FORMAT_FAIL, FORMAT_REC)
                for word in RERUN_WORDS:
                    self.assertNotIn(word, all_text(out))

    def test_an_organisation_named_like_an_error_text_keeps_its_verdict(self):
        body = settings(False)
        body[0]["name"] = "timeout 403 forbidden 404 429"
        out = self.t.transform(body)
        self.assertIs(self.verdict(out), False)
        self.assertEqual(out["additionalInfo"]["dataCollection"]["status"], "success")

    def test_the_off_setting_is_worded_without_the_raw_key_name(self):
        out = self.t.transform(settings(False))
        self.assertIs(self.verdict(out), False)
        self.assertEqual(self.wording(out)[0], ["The organisation setting for automatic roaming client updates is off: roaming clients are not updated automatically"])
        self.assertNotIn("user_agents_auto_update", all_text(out))
        self.assertIn("userAgentsAutoUpdate", out["additionalInfo"]["transformation"]["inputSummary"])

    def test_the_reasons_say_which_setting_is_off(self):
        off = self.t.transform(settings(False))
        self.assertIn("setting for automatic roaming client updates is off", reasons(off))
        self.assertIn("turn on automatic roaming client updates", " | ".join(off["additionalInfo"]["evaluation"]["recommendations"]))
        self.assertNotIn("user_agents_auto_update", all_text(off))
        self.assertIs(off["additionalInfo"]["transformation"]["inputSummary"]["userAgentsAutoUpdate"], False)
        on = self.t.transform(settings(True))
        self.assertIn("setting for automatic roaming client updates is on", reasons(on, "passReasons"))
        self.assertNotIn("user_agents_auto_update", all_text(on))
        self.assertIs(on["additionalInfo"]["transformation"]["inputSummary"]["userAgentsAutoUpdate"], True)

    def test_the_agent_list_adds_clients_behind_and_per_device_overrides(self):
        listing = agents_body(agent(version="1.2.3"), agent(version="1.2.3"), agent(version="1.1.0"),
                              agent(kind="macos", version="3.0.0"), agent(kind="macos", version="2.9.0", auto=False),
                              agent(status="uninstalled", version="0.1.0"))
        for base, value in ((settings(True), True), (settings(False), False)):
            out = self.t.transform({"settings": base, "agents": listing})
            self.assertIs(self.verdict(out), value)
            findings = " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"])
            self.assertIn("2 of 5 live clients run an agent older than the newest version in use in this organisation (by agent type: macos 1, windows 1)", findings)
            self.assertIn("1 live clients have automatic updates switched off on the device itself", findings)
            self.assertIn("update the 2 roaming clients", " | ".join(out["additionalInfo"]["evaluation"]["recommendations"]).lower())
            self.assertEqual(out["additionalInfo"]["transformation"]["inputSummary"]["agentDetail"]["behindNewestVersion"], 2)

    def test_a_partial_agent_list_says_so_and_still_leaves_the_value_alone(self):
        out = self.t.transform({"settings": settings(True), "agents": agents_body(agent(version="1.0.0"), agent(), more=True)})
        self.assertIs(self.verdict(out), True)
        self.assertIn("more than one page", " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"]))

    def test_on_passes_and_off_fails(self):
        on = self.t.transform(settings(True))
        self.measured(on)
        self.assertIs(self.verdict(on), True)
        self.assertTrue(on["additionalInfo"]["evaluation"]["passReasons"])
        off = self.t.transform(settings(False))
        self.measured(off)
        self.assertIs(self.verdict(off), False)
        self.assertTrue(off["additionalInfo"]["evaluation"]["recommendations"])

    def test_a_raw_body_under_data_is_read(self):
        self.assertIs(self.verdict(self.t.transform(raw(*settings(False)))), False)

    def test_anything_but_exactly_one_record_is_never_judged(self):
        for body in (settings(True, org=1) + settings(False, org=2), settings(True) + settings(False),
                     settings(True) + settings(True)):
            with self.subTest(body=str(body)[:30]):
                out = self.t.transform(body)
                self.not_measured(out)
                self.assertIn("exactly one", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_a_missing_or_odd_setting_is_not_measured(self):
        record = settings(True)
        del record[0]["user_agents_auto_update"]
        self.not_measured(self.t.transform(record))
        for odd in ("true", 1, None, "on"):
            with self.subTest(value=odd):
                record = settings(True)
                record[0]["user_agents_auto_update"] = odd
                self.not_measured(self.t.transform(record))

    def test_a_policies_body_is_the_wrong_envelope(self):
        self.not_measured(self.t.transform([policy(1, FULL)]))

    def test_the_output_contract(self):
        self.assertEqual(set(self.t.transform(self.GOOD)["transformedResponse"]), {self.KEY})


class CountsChecks(Base):
    RESOURCE = "roaming clients"
    EMPTY_TAIL = None

    def empty_fail(self, offline_text=None):
        head = "No live DNSFilter roaming clients were found for this organisation, "
        return head + ("and " + offline_text + ", " if offline_text else "") + self.EMPTY_TAIL

    def test_an_empty_fleet_says_nothing_is_active_and_does_not_blame_the_key(self):
        out = self.assert_cause(counts(), self.empty_fail(), EMPTY_REC)
        for word in RERUN_WORDS:
            self.assertNotIn(word, all_text(out))
        self.assertIn("no live roaming clients", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_a_fleet_of_only_offline_clients_says_how_many_are_offline(self):
        for body, text in ((counts(pending=2, uninstalled=1), "only 3 offline (uninstalled or pending-uninstall) roaming clients exist"),
                           (counts(uninstalled=1), "only 1 offline (uninstalled or pending-uninstall) roaming client exists"),
                           (counts(pending=4), "only 4 offline (uninstalled or pending-uninstall) roaming clients exist")):
            with self.subTest(body=body):
                out = self.assert_cause(body, self.empty_fail(text), EMPTY_REC)
                for word in RERUN_WORDS:
                    self.assertNotIn(word, all_text(out))

    def test_buckets_that_do_not_add_up_and_a_missing_state_are_an_unexpected_format(self):
        short = {"protected": 16, "unprotected": 0, "bypassed": 0, "pending_uninstall": 0, "uninstalled": 0, "all": 36}
        broken = counts(3, 1)
        del broken["bypassed"]
        for body in (short, broken, dict(counts(3, 1), protected="3"), [counts(3, 1)]):
            with self.subTest(body=str(body)[:40]):
                out = self.assert_cause(body, FORMAT_FAIL, FORMAT_REC)
                for word in RERUN_WORDS:
                    self.assertNotIn(word, all_text(out))

    def test_counts_that_are_not_numbers_are_not_measured(self):
        for bad in ("5", None, True, -1, 2.5, [1]):
            with self.subTest(value=bad):
                body = counts(3, 1, 0)
                body["protected"] = bad
                self.not_measured(self.t.transform(body))

    def test_buckets_that_do_not_add_up_to_all_are_not_measured(self):
        """The reviewer's case: 16 protected but all 36 means 20 clients sit in a bucket this read does not show."""
        body = {"protected": 16, "unprotected": 0, "bypassed": 0, "pending_uninstall": 0, "uninstalled": 0, "all": 36}
        out = self.t.transform(body)
        self.not_measured(out)
        self.assertIn("add up", out["additionalInfo"]["dataCollection"]["errors"][0])
        body["all"] = 15
        self.not_measured(self.t.transform(body))
        body["all"] = 16
        self.assertIsNotNone(self.verdict(self.t.transform(body)))

    def test_a_counts_body_missing_a_state_is_not_measured(self):
        for key in ("protected", "unprotected", "bypassed", "pending_uninstall", "uninstalled", "all"):
            with self.subTest(missing=key):
                body = counts(3, 1, 0)
                del body[key]
                self.not_measured(self.t.transform(body))

    def test_a_list_is_the_wrong_envelope(self):
        self.not_measured(self.t.transform([counts(3, 1, 0)]))
        self.not_measured(self.t.transform(settings(True)))

    def test_a_raw_body_under_data_is_read(self):
        out = self.t.transform({"data": counts(3, 1, 0)})
        self.assertIsNotNone(self.verdict(out))


class PercentageTests(AgentGuidance, CountsChecks, unittest.TestCase):
    KEY = "roamingClientProtectedPercentage"
    FILE = "roamingclientprotectedpercentage.py"
    GOOD = counts(19, 1)
    GOOD_VALUE = 95.0
    EMPTY_TAIL = "so there is no protection percentage to measure"
    BASES = (counts(19, 1), counts(1, 1), counts(), counts(uninstalled=4), counts(10, 0, 2, 1, 3), {"error": "x"})

    WRAP = "counts"

    def plain(self, base):
        return base

    def listing(self):
        return agents_body(agent(), agent(), agent("unprotected", version="1.1.0"), agent("unprotected", kind="macos", version="3.0.0"),
                           agent("bypassed", kind="macos", version="2.0.0"), agent(status="uninstalled", version="0.1.0"))

    def test_the_agent_list_adds_a_breakdown_without_touching_the_value(self):
        base = counts(protected=2, unprotected=2, bypassed=1, pending=1, uninstalled=3)
        out = self.t.transform({"counts": base, "agents": self.listing()})
        plain = self.t.transform(base)
        self.assertEqual(out["transformedResponse"], plain["transformedResponse"])
        findings = " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"])
        self.assertIn("by state: bypassed 1, unprotected 2; by agent type: macos 2, windows 1", findings)
        self.assertIn("2 of 5 live clients run an agent older than the newest version in use in this organisation (by agent type: macos 1, windows 1)", findings)
        self.assertIn("Update the 2 roaming clients", " | ".join(out["additionalInfo"]["evaluation"]["recommendations"]))
        self.assertEqual(out["additionalInfo"]["transformation"]["inputSummary"]["agentDetail"]["notProtectedByState"],
                         {"unprotected": 2, "bypassed": 1})

    def test_a_partial_agent_list_says_so(self):
        out = self.t.transform({"counts": counts(protected=2, unprotected=1), "agents": agents_body(agent(), more=True)})
        self.assertIn("more than one page", " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"]))

    def test_the_bar_is_95_percent_and_is_surfaced_in_the_result(self):
        met = self.t.transform(counts(protected=19, unprotected=1))
        self.assertEqual(met["transformedResponse"]["passBar"], 95)
        self.assertEqual(met["additionalInfo"]["transformation"]["inputSummary"]["requiredPercent"], 95)
        self.assertIn("meets the 95% bar", reasons(met, "passReasons"))
        short = self.t.transform(counts(protected=94, unprotected=6))
        self.assertEqual(self.verdict(short), 94.0)
        self.assertIn("below the 95% bar", reasons(short))
        self.assertNotIn("100%", reasons(short))

    def test_the_reasons_give_the_counts_the_gap_and_the_offline_clients(self):
        out = self.t.transform(counts(protected=90, unprotected=6, bypassed=4, pending=1, uninstalled=3))
        text = reasons(out)
        self.assertIn("Protected 90 of 100 live DNSFilter roaming clients (90.0%), below the 95% bar", text)
        self.assertIn("Not protected: 6 unprotected and 4 bypassed", text)
        self.assertIn("3 uninstalled and 1 pending-uninstall (offline) clients are not counted", text)
        self.assertIn("5 more protected clients needed to reach 95%", text)
        recommendations = " | ".join(out["additionalInfo"]["evaluation"]["recommendations"])
        self.assertIn("6 unprotected clients", recommendations)
        self.assertIn("4 bypassed clients", recommendations)
        ok = self.t.transform(counts(protected=20, uninstalled=2))
        self.assertIn("Protected 20 of 20 live DNSFilter roaming clients (100.0%), meets the 95% bar. 2 uninstalled", reasons(ok, "passReasons"))

    def test_the_bar_is_decided_on_exact_counts_not_a_rounded_value(self):
        """94.995 percent must not round up to 95.0 and pass; exactly 95 percent still passes."""
        just_below = self.t.transform(counts(protected=18999, unprotected=1001))
        self.assertEqual(self.verdict(just_below), 94.99)
        self.assertIn("below the 95% bar", reasons(just_below))
        self.assertIn("1 more protected client needed", reasons(just_below))
        exact = self.t.transform(counts(protected=19000, unprotected=1000))
        self.assertEqual(self.verdict(exact), 95.0)
        self.assertIn("meets the 95% bar", reasons(exact, "passReasons"))
        self.assertEqual(exact["additionalInfo"]["evaluation"]["failReasons"], [])

    def test_one_more_needed_is_singular(self):
        self.assertIn("1 more protected client needed", reasons(self.t.transform(counts(protected=18, unprotected=2))))

    def test_the_percentage_is_protected_over_live_clients(self):
        out = self.t.transform(counts(protected=7, unprotected=2, bypassed=1, pending=4, uninstalled=9))
        self.measured(out)
        self.assertEqual(self.verdict(out), 70.0)
        self.assertEqual(out["transformedResponse"]["liveRoamingClients"], 10)
        self.assertEqual(out["transformedResponse"]["protectedRoamingClients"], 7)

    def test_uninstalled_and_pending_clients_are_not_in_the_population(self):
        self.assertEqual(self.verdict(self.t.transform(counts(protected=5, pending=3, uninstalled=40))), 100.0)

    def test_it_floors_to_two_decimals(self):
        self.assertEqual(self.verdict(self.t.transform(counts(protected=2, unprotected=1))), 66.66)

    def test_wording_follows_the_target_without_changing_the_number(self):
        high = self.t.transform(counts(protected=20))
        self.assertTrue(high["additionalInfo"]["evaluation"]["passReasons"])
        low = self.t.transform(counts(protected=1, unprotected=1))
        self.assertEqual(self.verdict(low), 50.0)
        self.assertTrue(low["additionalInfo"]["evaluation"]["failReasons"])
        self.assertTrue(low["additionalInfo"]["evaluation"]["recommendations"])

    def test_no_live_client_is_not_measured_never_0_or_100(self):
        """An empty fleet, or one with only uninstalled clients, has no percentage."""
        for body in (counts(), counts(uninstalled=62), counts(pending=3, uninstalled=5)):
            with self.subTest(body=body):
                out = self.t.transform(body)
                self.not_measured(out)
                self.assertIn("no live roaming clients", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_the_output_contract(self):
        self.assertEqual(set(self.t.transform(self.GOOD)["transformedResponse"]),
                         {self.KEY, "liveRoamingClients", "protectedRoamingClients", "passBar"})


class UnprotectedCountTests(AgentGuidance, CountsChecks, unittest.TestCase):
    KEY = "unprotectedRoamingClientsCount"
    FILE = "unprotectedroamingclientscount.py"
    GOOD = counts(20, 0)
    GOOD_VALUE = 0
    EMPTY_TAIL = "so there is nothing to count"
    BASES = (counts(20, 0), counts(5, 2, 3, 1, 4), counts(), counts(uninstalled=4), {"error": "x"})

    WRAP = "counts"

    def plain(self, base):
        return base

    def listing(self):
        return agents_body(agent(), agent(), agent("unprotected", version="1.1.0"), agent("unprotected", kind="macos", version="3.0.0"),
                           agent("bypassed", kind="macos", version="2.0.0"), agent(status="uninstalled", version="0.1.0"))

    def test_the_agent_list_adds_a_breakdown_without_touching_the_value(self):
        base = counts(protected=2, unprotected=2, bypassed=1, pending=1, uninstalled=3)
        out = self.t.transform({"counts": base, "agents": self.listing()})
        plain = self.t.transform(base)
        self.assertEqual(out["transformedResponse"], plain["transformedResponse"])
        findings = " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"])
        self.assertIn("by state: bypassed 1, unprotected 2; by agent type: macos 2, windows 1", findings)
        self.assertIn("2 of 5 live clients run an agent older than the newest version in use in this organisation (by agent type: macos 1, windows 1)", findings)
        self.assertIn("Update the 2 roaming clients", " | ".join(out["additionalInfo"]["evaluation"]["recommendations"]))
        self.assertEqual(out["additionalInfo"]["transformation"]["inputSummary"]["agentDetail"]["notProtectedByState"],
                         {"unprotected": 2, "bypassed": 1})

    def test_a_partial_agent_list_says_so(self):
        out = self.t.transform({"counts": counts(protected=2, unprotected=1), "agents": agents_body(agent(), more=True)})
        self.assertIn("more than one page", " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"]))

    def test_offline_clients_are_excluded_and_the_reasons_say_so(self):
        out = self.t.transform(counts(protected=5, unprotected=2, bypassed=3, pending=1, uninstalled=4))
        text = reasons(out)
        self.assertIn("5 of 10 live DNSFilter roaming clients are not protected: 2 unprotected and 3 bypassed", text)
        self.assertIn("Offline clients are excluded from this count: 4 uninstalled and 1 pending-uninstall (offline) clients are not counted", text)
        self.assertEqual(out["additionalInfo"]["transformation"]["inputSummary"]["offlineClientsCounted"], False)
        self.assertIn("unprotected and bypassed clients only", " | ".join(out["additionalInfo"]["evaluation"]["additionalFindings"]))
        ok = self.t.transform(counts(protected=12, uninstalled=30, pending=2))
        self.assertEqual(self.verdict(ok), 0)
        self.assertIn("Offline clients are excluded: 30 uninstalled and 2 pending-uninstall", reasons(ok, "passReasons"))
        self.assertEqual(out["transformedResponse"][self.KEY], 5)

    def test_zero_is_given_only_when_live_clients_are_all_protected(self):
        out = self.t.transform(counts(protected=12, pending=2, uninstalled=30))
        self.measured(out)
        self.assertEqual(self.verdict(out), 0)
        self.assertIsNot(self.verdict(out), False)
        self.assertTrue(out["additionalInfo"]["evaluation"]["passReasons"])

    def test_unprotected_and_bypassed_clients_are_counted(self):
        out = self.t.transform(counts(protected=5, unprotected=2, bypassed=3, pending=1, uninstalled=4))
        self.measured(out)
        self.assertEqual(self.verdict(out), 5)
        self.assertEqual(out["transformedResponse"]["liveRoamingClients"], 10)
        self.assertTrue(out["additionalInfo"]["evaluation"]["failReasons"])
        self.assertTrue(out["additionalInfo"]["evaluation"]["recommendations"])

    def test_no_live_client_is_not_measured_never_0(self):
        for body in (counts(), counts(uninstalled=62), counts(pending=3)):
            with self.subTest(body=body):
                out = self.t.transform(body)
                self.not_measured(out)
                self.assertIn("no live roaming clients", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_the_output_contract(self):
        self.assertEqual(set(self.t.transform(self.GOOD)["transformedResponse"]), {self.KEY, "liveRoamingClients"})


def make_sandbox_twin(cls):
    twin = type(cls.__name__ + "InTheProductionSandbox", (cls, unittest.TestCase), {"SANDBOX": True})
    return unittest.skipUnless(HAVE_SANDBOX, "RestrictedPython not installed")(twin)


# PolicyChecks classes mix in unittest.TestCase here so they are collected once each.
CsamTests = type("CsamTests", (CsamTests, unittest.TestCase), {})
ThreatTests = type("ThreatTests", (ThreatTests, unittest.TestCase), {})
CsamInTheProductionSandboxTests = make_sandbox_twin(CsamTests)
ThreatInTheProductionSandboxTests = make_sandbox_twin(ThreatTests)
AutoUpdateInTheProductionSandboxTests = make_sandbox_twin(AutoUpdateTests)
PercentageInTheProductionSandboxTests = make_sandbox_twin(PercentageTests)
UnprotectedCountInTheProductionSandboxTests = make_sandbox_twin(UnprotectedCountTests)


if __name__ == "__main__":
    unittest.main()
