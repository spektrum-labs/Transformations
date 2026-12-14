"""Security Hub control counts and the shared helper block.

excessiveIAMPermissionsFindingsCount, publiclySharedFileCount and staleUserAccountsCount are integer counts of
distinct resources with a FAILED finding for their controls. A count needs every control to carry a status and
the whole findings list read: otherwise it is None (not evaluated), with a lower bound when failures were seen.

The control-status transforms in this folder share one helper block copied from isguarddutyenabled.py (production
loads one file per URL, so the helpers cannot be imported). The last test keeps the new copies byte-identical.
Each case runs as plain Python and in the production RestrictedPython sandbox. All payloads are synthetic.
"""
import functools
import importlib.util
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]


@functools.lru_cache(maxsize=None)
def plain(name):
    spec = importlib.util.spec_from_file_location("awssh_count_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform


@functools.lru_cache(maxsize=None)
def sandboxed(name):
    pytest.importorskip("RestrictedPython")
    sys.path.insert(0, str(ROOT / "tools"))
    import restricted_sandbox
    return restricted_sandbox.load((HERE / (name + ".py")).read_text())["transform"]


LOADERS = [plain, sandboxed]
LOADER_IDS = ["plain", "sandbox"]

# name -> (key, controls)
COUNTS = {
    "excessiveiampermissionsfindingscount": ("excessiveIAMPermissionsFindingsCount", ["IAM.1", "IAM.21"]),
    "publiclysharedfilecount": ("publiclySharedFileCount", ["S3.2", "S3.3"]),
    "staleuseraccountscount": ("staleUserAccountsCount", ["IAM.8"]),
}


def finding(control, status, resource="arn:aws:s3:::synthetic-0"):
    return {"Id": "finding/" + control + "/" + resource, "Resources": [{"Id": resource, "Type": "Synthetic"}],
            "Compliance": {"Status": status, "SecurityControlId": control},
            "Severity": {"Label": "MEDIUM"}, "RecordState": "ACTIVE"}


def page(findings, token=None):
    body = {"Findings": findings}
    if token:
        body["NextToken"] = token
    return {"result": body}


def passing(controls):
    return [finding(c, "PASSED") for c in controls]


def value(out, key):
    return out["transformedResponse"][key]


def assert_not_evaluated(out, key):
    assert value(out, key) is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"
    assert out["additionalInfo"]["dataCollection"]["errors"]
    assert out["additionalInfo"]["evaluation"]["passReasons"] == []


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNTS))
def test_every_control_passing_is_a_measured_zero(loader, name):
    key, controls = COUNTS[name]
    out = loader(name)(page(passing(controls)))
    assert value(out, key) == 0 and not isinstance(value(out, key), bool)
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNTS))
def test_counts_distinct_failing_resources(loader, name):
    key, controls = COUNTS[name]
    failing = [finding(controls[0], "FAILED", "res-a"), finding(controls[-1], "FAILED", "res-a"),
               finding(controls[0], "FAILED", "res-b"), finding(controls[0], "PASSED", "res-c")]
    out = loader(name)(page(passing(controls) + failing))
    assert value(out, key) == 2
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNTS))
def test_a_partial_page_is_never_a_total(loader, name):
    key, controls = COUNTS[name]
    assert_not_evaluated(loader(name)(page(passing(controls), token="next")), key)
    out = loader(name)(page(passing(controls) + [finding(controls[0], "FAILED", "res-a")], token="next"))
    assert_not_evaluated(out, key)
    assert out["transformedResponse"][key + "AtLeast"] == 1


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNTS))
def test_an_absent_control_is_not_a_zero(loader, name):
    key, controls = COUNTS[name]
    assert_not_evaluated(loader(name)(page([finding("GuardDuty.1", "PASSED")])), key)
    if len(controls) > 1:
        assert_not_evaluated(loader(name)(page(passing(controls[:1]))), key)


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNTS))
def test_a_failing_finding_with_no_resource_id_is_unreadable(loader, name):
    key, controls = COUNTS[name]
    bad = {"Compliance": {"Status": "FAILED", "SecurityControlId": controls[0]}}
    assert_not_evaluated(loader(name)(page(passing(controls) + [bad])), key)


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNTS))
@pytest.mark.parametrize("body", [{}, None, "{}", "not json", {"error": "x"}, {"statusCode": 403},
                                  {"__type": "AccessDeniedException"}, {"hello": "world"}, {"Findings": []}],
                         ids=["empty", "null", "empty-text", "not-json", "error", "403", "aws-error", "unrelated",
                              "no-findings"])
def test_bodies_that_prove_nothing_are_not_evaluated(loader, name, body):
    assert_not_evaluated(loader(name)(body), COUNTS[name][0])


def split(path):
    """(helper block, constants, transform section) of a control-status file."""
    text = path.read_text()
    start = text.index('"""', 3) + 3
    consts = text.index("CRITERIA_KEY = ") if "CRITERIA_KEY = " in text else text.index("TRANSFORM_ID = ")
    tail = text.index("\n\ndef ", consts)
    return text[start:consts], text[consts:tail], text[tail:]


# ispublicstoragebucketexposed.py keeps its own older helpers (inverted key, different response builder);
# it is the one file with a control_status_map outside this family.
OWN_HELPERS = {"ispublicstoragebucketexposed.py"}
BOOLEAN_FAMILY = ["areadminaccountsseparate", "aredlppoliciesconfigured", "isiamloggingenabled", "ismfaenforcedforusers",
                  "iscloudtraillogfilevalidationenabled", "isebsencryptionbydefaultenabled",
                  "iss3accountpublicaccessblockenabled", "isadminauditloggingenabled", "isunifiedauditloggingenabled",
                  "issensitivedatadiscoveryenabled", "isruntimethreatdetectionenabled",
                  "iskubernetesauditloggingenabled", "iscontainervulnerabilityscanningenabled",
                  "isscheduledscanningenabled"]


def helper_files():
    return sorted(p.name for p in HERE.glob("*.py")
                  if "def control_status_map" in p.read_text() and not p.name.startswith("test_"))


def test_the_family_is_what_this_test_thinks_it_is():
    expected = set(n + ".py" for n in BOOLEAN_FAMILY + sorted(COUNTS)) | {
        "isguarddutyenabled.py", "compliancepercentage.py", "criticalopenfindingscount.py",
        "unencryptedstorageresourcecount.py"} | OWN_HELPERS
    assert set(helper_files()) == expected


@pytest.mark.parametrize("name", [n for n in helper_files() if n not in OWN_HELPERS])
def test_helper_block_matches_the_reference_copy(name):
    assert split(HERE / name)[0] == split(HERE / "isguarddutyenabled.py")[0]


@pytest.mark.parametrize("name", BOOLEAN_FAMILY)
def test_boolean_transform_matches_the_reference_copy(name):
    assert split(HERE / (name + ".py"))[2] == split(HERE / "isguarddutyenabled.py")[2]


@pytest.mark.parametrize("name", sorted(COUNTS))
def test_count_transform_matches_across_the_count_family(name):
    assert split(HERE / (name + ".py"))[2] == split(HERE / "staleuseraccountscount.py")[2]


# --- which findings count ---------------------------------------------------------------------

def sh(control, status, region="us-east-1", record="ACTIVE", workflow="NEW", resource="res-a"):
    f = finding(control, status, resource)
    f.update({"Region": region, "AwsAccountId": "000000000000", "RecordState": record,
              "Workflow": {"Status": workflow}})
    return f


BOOL = ("iscloudtraillogfilevalidationenabled", "isCloudTrailLogFileValidationEnabled", "CloudTrail.4")


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_same_control_passing_in_one_region_and_failing_in_another_is_false(loader):
    name, key, control = BOOL
    out = loader(name)(page([sh(control, "PASSED"), sh(control, "FAILED", region="eu-west-1")]))
    assert value(out, key) is False


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_archived_findings_are_history(loader):
    name, key, control = BOOL
    assert value(loader(name)(page([sh(control, "PASSED"), sh(control, "FAILED", record="ARCHIVED")])), key) is True
    assert_not_evaluated(loader(name)(page([sh(control, "PASSED", record="ARCHIVED")])), key)


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", ["isguarddutyenabled", "ismfaenforcedforusers", BOOL[0]])
def test_a_suppressed_pass_is_not_evidence_of_a_pass(loader, name):
    key = {"isguarddutyenabled": "isGuardDutyEnabled", "ismfaenforcedforusers": "isMFAEnforcedForUsers"}.get(name, BOOL[1])
    control = {"isguarddutyenabled": "GuardDuty.1", "ismfaenforcedforusers": "IAM.5"}.get(name, BOOL[2])
    out = loader(name)(page([sh(control, "PASSED", workflow="SUPPRESSED")]))
    assert_not_evaluated(out, key)
    assert "SUPPRESSED" in out["additionalInfo"]["dataCollection"]["errors"][0]
    assert value(loader(name)(page([sh(control, "PASSED", workflow=" suppressed ")])), key) is None
    out = loader(name)(page([sh(control, "PASSED", workflow="SUPPRESSED"), sh(control, "PASSED", resource="res-b")]))
    assert value(out, key) is True
    out = loader(name)(page([sh(control, "PASSED", workflow="SUPPRESSED"), sh(control, "FAILED", resource="res-b")]))
    assert value(out, key) is False
    # suppressing a failure does not fix the resource
    assert value(loader(name)(page([sh(control, "FAILED", workflow="SUPPRESSED")])), key) is False
    assert value(loader(name)(page([sh(control, "PASSED"), sh(control, "FAILED", workflow="SUPPRESSED",
                                                               resource="res-b")])), key) is False


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_compliance_score_skips_suppressed_passes_and_scores_pass_beside_not_available(loader):
    out = loader("compliancepercentage")(page([sh("IAM.1", "PASSED", workflow="SUPPRESSED"), sh("IAM.4", "FAILED"),
                                               sh("S3.1", "PASSED"), sh("S3.1", "NOT_AVAILABLE", resource="res-b"),
                                               sh("EC2.7", "NOT_AVAILABLE"), sh("RDS.3", "PASSED", record="ARCHIVED")]))
    inner = out["transformedResponse"]
    # S3.1 (pass beside NOT_AVAILABLE) passes; IAM.4 fails; IAM.1 (suppressed pass only), EC2.7 and archived RDS.3 are out
    assert (inner["passingControls"], inner["totalControls"], inner["compliancePercentage"]) == (1, 2, 50)


# Judged per resource: FAILED means that resource did not pass; NOT_AVAILABLE or WARNING means it was not evaluated.
# name -> (key, controls). The first six were brought onto the shared helper in the change that added the others.
PER_RESOURCE = {
    "areadminaccountsseparate": ("areAdminAccountsSeparate", ["IAM.1", "IAM.4"]),
    "aredlppoliciesconfigured": ("areDLPPoliciesConfigured", ["Macie.1", "Macie.2"]),
    "isguarddutyenabled": ("isGuardDutyEnabled", ["GuardDuty.1"]),
    "isiamloggingenabled": ("isIAMLoggingEnabled", ["CloudTrail.1"]),
    "ismfaenforcedforusers": ("isMFAEnforcedForUsers", ["IAM.5"]),
    "unencryptedstorageresourcecount": ("unencryptedStorageResourceCount", ["EC2.7", "RDS.3", "EFS.1"]),
    BOOL[0]: (BOOL[1], [BOOL[2]]),
}


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(PER_RESOURCE))
@pytest.mark.parametrize("status", ["NOT_AVAILABLE", "WARNING"])
def test_not_evaluated_duplicate_on_the_same_resource_is_still_a_pass(loader, name, status):
    key, controls = PER_RESOURCE[name]
    out = loader(name)(page([sh(c, "PASSED") for c in controls] + [sh(controls[0], status)]))
    assert value(out, key) is True
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(PER_RESOURCE))
@pytest.mark.parametrize("status", ["NOT_AVAILABLE", "WARNING"])
def test_a_resource_not_evaluated_beside_a_passing_one_is_not_a_pass(loader, name, status):
    key, controls = PER_RESOURCE[name]
    out = loader(name)(page([sh(c, "PASSED") for c in controls] + [sh(controls[0], status, resource="res-b")]))
    assert_not_evaluated(out, key)
    assert "1 of 2 resources not evaluated" in out["additionalInfo"]["dataCollection"]["errors"][0]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(PER_RESOURCE))
@pytest.mark.parametrize("status", ["NOT_AVAILABLE", "WARNING"])
def test_not_evaluated_resource_alone_is_not_evaluated(loader, name, status):
    key, controls = PER_RESOURCE[name]
    out = loader(name)(page([sh(c, "PASSED") for c in controls[1:]] + [sh(controls[0], status)]))
    assert_not_evaluated(out, key)
    assert "NOT_AVAILABLE or WARNING (resource not evaluated) for: " + controls[0] in out["additionalInfo"]["dataCollection"]["errors"][0]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(PER_RESOURCE))
def test_a_control_whose_only_pass_is_suppressed_names_the_suppression(loader, name):
    key, controls = PER_RESOURCE[name]
    out = loader(name)(page([sh(c, "PASSED") for c in controls[1:]] + [sh(controls[0], "PASSED", workflow="SUPPRESSED")]))
    assert_not_evaluated(out, key)
    assert "SUPPRESSED were skipped (not evidence of a pass) for: " + controls[0] in out["additionalInfo"]["dataCollection"]["errors"][0]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(PER_RESOURCE))
def test_a_failure_beside_a_warning_is_still_false(loader, name):
    key, controls = PER_RESOURCE[name]
    out = loader(name)(page([sh(c, "PASSED") for c in controls] + [sh(controls[0], "WARNING", resource="res-b"),
                                                                    sh(controls[0], "FAILED", resource="res-c")]))
    assert value(out, key) is False


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNTS))
def test_a_warning_resource_is_left_out_of_a_count(loader, name):
    key, controls = COUNTS[name]
    out = loader(name)(page(passing(controls) + [finding(controls[0], "WARNING", "res-a"),
                                                 finding(controls[0], "FAILED", "res-b")]))
    assert value(out, key) == 1
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    # a count of 0 is never returned while a resource is left unevaluated
    out = loader(name)(page(passing(controls) + [finding(controls[0], "WARNING", "res-a")]))
    assert_not_evaluated(out, key)
    assert "1 of 2 resources not evaluated" in out["additionalInfo"]["dataCollection"]["errors"][0]
    # only WARNING / NOT_AVAILABLE for a control: nothing evaluated, no count
    only = [finding(controls[0], "WARNING", "res-a"), finding(controls[0], "NOT_AVAILABLE", "res-b")] + passing(controls[1:])
    assert_not_evaluated(loader(name)(page(only)), key)


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_status_is_read_in_any_case(loader):
    name, key, control = BOOL
    assert value(loader(name)(page([sh(control, " passed ")])), key) is True
    assert value(loader(name)(page([sh(control, "failed")])), key) is False


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_a_pass_states_its_regions_and_accounts(loader):
    name, key, control = BOOL
    out = loader(name)(page([sh(control, "PASSED"), sh(control, "PASSED", region="eu-west-1")]))
    assert value(out, key) is True
    summary = out["additionalInfo"]["transformation"]["inputSummary"]
    assert summary == {"regions": ["eu-west-1", "us-east-1"], "accounts": ["000000000000"]}
    assert "regions: eu-west-1, us-east-1" in out["additionalInfo"]["evaluation"]["passReasons"][0]


RUNTIME = ["GuardDuty.11", "GuardDuty.7", "GuardDuty.12", "GuardDuty.13"]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_runtime_detection_needs_every_runtime_control(loader):
    name, key = "isruntimethreatdetectionenabled", "isRuntimeThreatDetectionEnabled"
    assert value(loader(name)(page([sh(c, "PASSED") for c in RUNTIME])), key) is True
    for control in RUNTIME[1:]:
        others = [sh(c, "PASSED") for c in RUNTIME if c != control]
        assert value(loader(name)(page(others + [sh(control, "FAILED")])), key) is False, control
        # a control disabled in Security Hub has no ACTIVE finding: not a pass
        assert_not_evaluated(loader(name)(page(others)), key)
    # disabled agent controls beside a failing one: still False
    assert value(loader(name)(page([sh("GuardDuty.11", "FAILED")])), key) is False


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_kubernetes_audit_logging_reads_eks8_not_guardduty5(loader):
    name, key = "iskubernetesauditloggingenabled", "isKubernetesAuditLoggingEnabled"
    assert value(loader(name)(page([sh("EKS.8", "PASSED")])), key) is True
    assert value(loader(name)(page([sh("EKS.8", "PASSED"), sh("EKS.8", "FAILED", resource="res-b")])), key) is False
    # GuardDuty EKS audit-log monitoring passing says nothing about the clusters' own audit logs
    assert_not_evaluated(loader(name)(page([sh("GuardDuty.5", "PASSED")])), key)
    assert value(loader(name)(page([sh("GuardDuty.5", "FAILED"), sh("EKS.8", "PASSED")])), key) is True


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_scheduled_scanning_needs_ec2_ecr_and_lambda_scanning(loader):
    name, key = "isscheduledscanningenabled", "isScheduledScanningEnabled"
    required = ["Inspector.1", "Inspector.2", "Inspector.4"]
    assert value(loader(name)(page([sh(c, "PASSED") for c in required])), key) is True
    for control in required:
        others = [sh(c, "PASSED") for c in required if c != control]
        assert value(loader(name)(page(others + [sh(control, "FAILED")])), key) is False, control
        assert_not_evaluated(loader(name)(page(others)), key)
    # Lambda code scanning is not required (documented in the transform)
    assert value(loader(name)(page([sh(c, "PASSED") for c in required] + [sh("Inspector.3", "FAILED")])), key) is True


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_log_file_validation_with_no_trail_is_not_evaluated(loader):
    name, key, control = BOOL
    # no trail: CloudTrail.1 fails on the account and there is no CloudTrail.4 finding at all
    assert_not_evaluated(loader(name)(page([sh("CloudTrail.1", "FAILED"), sh("CloudTrail.2", "PASSED")])), key)
    assert_not_evaluated(loader(name)({"Findings": []}), key)
    assert_not_evaluated(loader(name)(page([sh(control, "NOT_AVAILABLE")])), key)
    assert_not_evaluated(loader(name)(page([sh(control, "PASSED", record="ARCHIVED")])), key)


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_counts_skip_archived_and_keep_suppressed_failures(loader):
    name = "staleuseraccountscount"
    key = COUNTS[name][0]
    out = loader(name)(page([sh("IAM.8", "PASSED", resource="u0"), sh("IAM.8", "FAILED", record="ARCHIVED", resource="u1"),
                             sh("IAM.8", "FAILED", workflow="SUPPRESSED", resource="u2")]))
    assert value(out, key) == 1


# --- empty scope, per-resource judging, and failure order (reviewer cases) -----------------------

# Positive keys ("is X enabled/configured/logging"): an empty scope is not evidence. name -> (key, controls)
POSITIVE = {
    "areadminaccountsseparate": ("areAdminAccountsSeparate", ["IAM.1", "IAM.4"]),
    "aredlppoliciesconfigured": ("areDLPPoliciesConfigured", ["Macie.1", "Macie.2"]),
    "isadminauditloggingenabled": ("isAdminAuditLoggingEnabled", ["CloudTrail.1"]),
    "iscloudtraillogfilevalidationenabled": ("isCloudTrailLogFileValidationEnabled", ["CloudTrail.4"]),
    "iscontainervulnerabilityscanningenabled": ("isContainerVulnerabilityScanningEnabled", ["Inspector.2"]),
    "isebsencryptionbydefaultenabled": ("isEBSEncryptionByDefaultEnabled", ["EC2.7"]),
    "isguarddutyenabled": ("isGuardDutyEnabled", ["GuardDuty.1"]),
    "isiamloggingenabled": ("isIAMLoggingEnabled", ["CloudTrail.1"]),
    "iskubernetesauditloggingenabled": ("isKubernetesAuditLoggingEnabled", ["EKS.8"]),
    "ismfaenforcedforusers": ("isMFAEnforcedForUsers", ["IAM.5"]),
    "isruntimethreatdetectionenabled": ("isRuntimeThreatDetectionEnabled", RUNTIME),
    "iss3accountpublicaccessblockenabled": ("isS3AccountPublicAccessBlockEnabled", ["S3.1"]),
    "isscheduledscanningenabled": ("isScheduledScanningEnabled", ["Inspector.1", "Inspector.2", "Inspector.4"]),
    "issensitivedatadiscoveryenabled": ("isSensitiveDataDiscoveryEnabled", ["Macie.2"]),
    "isunifiedauditloggingenabled": ("isUnifiedAuditLoggingEnabled", ["CloudTrail.1"]),
}
POSITIVE_NAMES = sorted(POSITIVE)
# Counts and scores: nothing in scope means nothing can fail, so an empty-scope PASSED stays a real pass.
COUNT_KEYS = {
    "excessiveiampermissionsfindingscount": ("excessiveIAMPermissionsFindingsCount", ["IAM.1", "IAM.21"]),
    "publiclysharedfilecount": ("publiclySharedFileCount", ["S3.2", "S3.3"]),
    "staleuseraccountscount": ("staleUserAccountsCount", ["IAM.8"]),
    "unencryptedstorageresourcecount": ("unencryptedStorageResourceCount", ["EC2.7", "RDS.3", "EFS.1"]),
}


def acct(control, status, account="111111111111", resource=None, region="us-east-1", reason=None):
    """A finding keyed by account and Region (no Resources list) unless a resource id is given."""
    comp = {"Status": status, "SecurityControlId": control}
    if reason:
        comp["StatusReasons"] = [{"ReasonCode": reason}]
    f = {"Compliance": comp, "AwsAccountId": account, "Region": region, "RecordState": "ACTIVE"}
    if resource:
        f["Resources"] = [{"Type": "Synthetic", "Id": resource}]
    return f


def empty(control, account="111111111111", region="us-east-1"):
    """Security Hub's account-level PASSED finding when no resource is in scope for the control."""
    f = acct(control, "PASSED", account, region=region, reason="CONFIG_EVALUATIONS_EMPTY")
    f["Resources"] = [{"Type": "AwsAccount", "Id": "AWS::::Account:" + account}]
    return f


def error_text(out):
    return out["additionalInfo"]["dataCollection"]["errors"][0]


def test_the_empty_scope_constant_follows_the_key_polarity():
    for name in POSITIVE_NAMES:
        assert "EMPTY_SCOPE_IS_EVIDENCE = False\n" in (HERE / (name + ".py")).read_text(), name
    for name in sorted(COUNT_KEYS) + ["criticalopenfindingscount", "compliancepercentage"]:
        assert "EMPTY_SCOPE_IS_EVIDENCE = True\n" in (HERE / (name + ".py")).read_text(), name


def test_the_reviewers_empty_scope_bodies_read_not_evaluated():
    cloudtrail4 = {"Findings": [{"Resources": [{"Type": "AwsAccount", "Id": "AWS::::Account:111111111111"}],
                                 "Compliance": {"Status": "PASSED", "SecurityControlId": "CloudTrail.4",
                                                "StatusReasons": [{"ReasonCode": "CONFIG_EVALUATIONS_EMPTY"}]}}]}
    eks8 = {"Findings": [{"Resources": [{"Type": "AwsAccount", "Id": "AWS::::Account:111111111111"}],
                          "Compliance": {"Status": "PASSED", "SecurityControlId": "EKS.8",
                                         "StatusReasons": [{"ReasonCode": "CONFIG_EVALUATIONS_EMPTY"}]}}]}
    for loader in LOADERS:
        out = loader("iscloudtraillogfilevalidationenabled")(cloudtrail4)
        assert_not_evaluated(out, "isCloudTrailLogFileValidationEnabled")
        assert "CONFIG_EVALUATIONS_EMPTY" in error_text(out) and "no resource in scope" in error_text(out)
        assert_not_evaluated(loader("iskubernetesauditloggingenabled")(eks8), "isKubernetesAuditLoggingEnabled")


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", POSITIVE_NAMES)
def test_an_empty_scope_pass_is_not_evidence_for_a_positive_key(loader, name):
    key, controls = POSITIVE[name]
    real = [acct(c, "PASSED", resource="res-" + c) for c in controls]
    assert value(loader(name)(page(real)), key) is True
    for control in controls:
        swapped = [empty(control) if c == control else acct(c, "PASSED", resource="res-" + c) for c in controls]
        out = loader(name)(page(swapped))
        assert_not_evaluated(out, key)
        assert "CONFIG_EVALUATIONS_EMPTY" in error_text(out) and control in error_text(out)
    # the reason code is read in any case; a suppressed or archived empty finding changes nothing
    lowered = [dict(empty(controls[0]), RecordState="ACTIVE")] + [acct(c, "PASSED", resource="r") for c in controls[1:]]
    lowered[0]["Compliance"]["StatusReasons"] = [{"ReasonCode": " config_evaluations_empty "}]
    assert_not_evaluated(loader(name)(page(lowered)), key)
    # a failure still wins over an empty scope on another account
    assert value(loader(name)(page([empty(controls[0]), acct(controls[0], "FAILED", "222222222222", resource="r")])), key) is False


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", POSITIVE_NAMES)
def test_an_empty_scope_region_does_not_block_a_real_pass(loader, name):
    # multi-Region aggregation: a Region with no resources reports an empty scope while real resources pass elsewhere
    key, controls = POSITIVE[name]
    findings = [acct(c, "PASSED", resource="res-" + c) for c in controls] + [empty(controls[0], region="eu-west-1")]
    out = loader(name)(page(findings))
    assert value(out, key) is True
    # the empty-scope finding is not part of what the pass speaks for
    assert out["additionalInfo"]["transformation"]["inputSummary"]["regions"] == ["us-east-1"]
    # but with nothing real, or a real resource not evaluated beside it, it still reads None
    assert_not_evaluated(loader(name)(page([empty(c, region="eu-west-1") for c in controls])), key)
    left_out = findings + [acct(controls[0], "NOT_AVAILABLE", resource="res-left-out")]
    assert_not_evaluated(loader(name)(page(left_out)), key)


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", POSITIVE_NAMES)
@pytest.mark.parametrize("reasons", [{"ReasonCode": "CONFIG_EVALUATIONS_EMPTY"}, ["CONFIG_EVALUATIONS_EMPTY"],
                                     [" config_evaluations_empty ", {"ReasonCode": "OTHER"}]],
                         ids=["dict", "strings", "mixed"])
def test_the_empty_scope_reason_is_read_in_every_shape(loader, name, reasons):
    key, controls = POSITIVE[name]
    f = empty(controls[0])
    f["Compliance"]["StatusReasons"] = reasons
    findings = [f] + [acct(c, "PASSED", resource="res-" + c) for c in controls[1:]]
    out = loader(name)(page(findings))
    assert_not_evaluated(out, key)
    assert "CONFIG_EVALUATIONS_EMPTY" in error_text(out)


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNT_KEYS))
def test_an_empty_scope_pass_keeps_a_count_at_zero(loader, name):
    key, controls = COUNT_KEYS[name]
    out = loader(name)(page([empty(c) for c in controls]))
    assert value(out, key) in (0, True) and value(out, key) is not None
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_an_empty_scope_pass_keeps_the_score_and_the_critical_count(loader):
    score = loader("compliancepercentage")(page([empty("S3.1")]))["transformedResponse"]
    assert score["compliancePercentage"] == 100
    crit = loader("criticalopenfindingscount")(page([empty("S3.1")]))["transformedResponse"]
    assert crit["criticalOpenFindingsCount"] is True and crit["openCriticalFindings"] == 0


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", POSITIVE_NAMES)
@pytest.mark.parametrize("status", ["NOT_AVAILABLE", "WARNING"])
def test_one_resource_not_evaluated_beside_a_pass_on_another_account_is_not_a_pass(loader, name, status):
    key, controls = POSITIVE[name]
    findings = [acct(c, "PASSED") for c in controls] + [acct(controls[0], status, "222222222222")]
    out = loader(name)(page(findings))
    assert_not_evaluated(out, key)
    assert "1 of 2 resources not evaluated" in error_text(out)
    assert "NOT_AVAILABLE or WARNING (resource not evaluated) for: " + controls[0] in error_text(out)


def test_the_reviewers_guardduty_and_iam5_bodies_are_not_evaluated():
    guardduty = {"Findings": [acct("GuardDuty.1", "PASSED", "111111111111"), acct("GuardDuty.1", "NOT_AVAILABLE", "222222222222")]}
    iam5 = {"Findings": [acct("IAM.5", "PASSED", resource="user-0")]
            + [acct("IAM.5", "NOT_AVAILABLE", resource="user-" + str(i)) for i in range(1, 10)]}
    for loader in LOADERS:
        out = loader("isguarddutyenabled")(guardduty)
        assert_not_evaluated(out, "isGuardDutyEnabled")
        assert out["additionalInfo"]["evaluation"]["passReasons"] == []
        assert "1 of 2 resources not evaluated" in error_text(out)
        out = loader("ismfaenforcedforusers")(iam5)
        assert_not_evaluated(out, "isMFAEnforcedForUsers")
        assert "9 of 10 resources not evaluated" in error_text(out)


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", POSITIVE_NAMES)
def test_a_pass_scope_lists_only_judged_accounts_and_regions(loader, name):
    key, controls = POSITIVE[name]
    findings = [acct(c, "PASSED", resource="res-" + c) for c in controls]
    # a PASSED in another account and Region speaks for itself; a NOT_AVAILABLE duplicate of the first resource (same
    # Region) is not part of what the pass speaks for
    findings.append(acct(controls[0], "PASSED", "333333333333", resource="res-other", region="eu-west-1"))
    findings.append(acct(controls[0], "NOT_AVAILABLE", "222222222222", resource="res-" + controls[0]))
    out = loader(name)(page(findings))
    assert value(out, key) is True
    assert out["additionalInfo"]["transformation"]["inputSummary"] == {"regions": ["eu-west-1", "us-east-1"],
                                                                       "accounts": ["111111111111", "333333333333"]}
    assert "222222222222" not in out["additionalInfo"]["evaluation"]["passReasons"][0]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", POSITIVE_NAMES)
def test_a_failure_listed_before_a_pass_for_the_same_resource_is_false(loader, name):
    key, controls = POSITIVE[name]
    rest = [acct(c, "PASSED", resource="res-" + c) for c in controls[1:]]
    failed = acct(controls[0], "FAILED", resource="res-a")
    passed = acct(controls[0], "PASSED", resource="res-a")
    assert value(loader(name)(page([failed, passed] + rest)), key) is False
    assert value(loader(name)(page([passed, failed] + rest)), key) is False
    assert value(loader(name)(page(rest + [failed, passed])), key) is False


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNT_KEYS))
def test_a_count_is_never_zero_while_a_resource_is_not_evaluated(loader, name):
    key, controls = COUNT_KEYS[name]
    res = lambda c: "res-" + c
    base = [acct(c, "PASSED", resource=res(c)) for c in controls]
    out = loader(name)(page(base + [acct(controls[0], "NOT_AVAILABLE", resource="res-left-out")]))
    assert_not_evaluated(out, key)
    assert "1 of 2 resources not evaluated" in error_text(out)
    # a positive count is still returned beside the resource left out
    out = loader(name)(page(base + [acct(controls[0], "NOT_AVAILABLE", resource="res-left-out"),
                                    acct(controls[0], "FAILED", resource="res-bad")]))
    assert value(out, key) in (1, False)
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_the_critical_count_is_never_zero_while_a_resource_is_not_evaluated(loader):
    passed = acct("S3.1", "PASSED", resource="bucket-a")
    left_out = acct("S3.1", "WARNING", resource="bucket-b")
    out = loader("criticalopenfindingscount")(page([passed, left_out]))
    assert_not_evaluated(out, "criticalOpenFindingsCount")
    assert "1 resource(s) were not evaluated" in error_text(out)
    # the same resource passing and NOT_AVAILABLE is a measured zero
    same = loader("criticalopenfindingscount")(page([passed, acct("S3.1", "NOT_AVAILABLE", resource="bucket-a")]))
    assert value(same, "criticalOpenFindingsCount") is True
    crit = dict(acct("S3.2", "FAILED", resource="bucket-c"), Severity={"Label": "CRITICAL"})
    out = loader("criticalopenfindingscount")(page([passed, left_out, crit]))
    assert value(out, "criticalOpenFindingsCount") is False and value(out, "openCriticalFindings") == 1


# --- one resource id in every Region, and findings with no usable resource id --------------------------------

def account_level(control, status, region, account="111111111111"):
    """An account-level control reports the same Resources[].Id in every Region."""
    return {"AwsAccountId": account, "Region": region, "Resources": [{"Id": "AWS::::Account:" + account}],
            "Compliance": {"SecurityControlId": control, "Status": status}}


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", POSITIVE_NAMES)
@pytest.mark.parametrize("status", ["NOT_AVAILABLE", "WARNING"])
def test_a_region_not_evaluated_is_not_covered_by_a_pass_in_another_region(loader, name, status):
    key, controls = POSITIVE[name]
    findings = [account_level(c, "PASSED", "us-east-1") for c in controls] + [account_level(controls[0], status, "eu-west-1")]
    out = loader(name)(page(findings))
    assert_not_evaluated(out, key)
    assert "1 of 2 resources not evaluated" in error_text(out)
    # the same Region: a duplicate on the same resource is fine
    same = [account_level(c, "PASSED", "us-east-1") for c in controls] + [account_level(controls[0], status, "us-east-1")]
    assert value(loader(name)(page(same)), key) is True


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_the_reviewers_cross_region_body_and_the_counts(loader):
    body = {"Findings": [account_level("GuardDuty.1", "PASSED", "us-east-1"), account_level("GuardDuty.1", "NOT_AVAILABLE", "eu-west-1")]}
    assert_not_evaluated(loader("isguarddutyenabled")(body), "isGuardDutyEnabled")
    ec2 = {"Findings": [account_level(c, s, r) for c in ["EC2.7", "RDS.3", "EFS.1"] for s, r in [("PASSED", "us-east-1")]]
           + [account_level("EC2.7", "NOT_AVAILABLE", "eu-west-1")]}
    assert_not_evaluated(loader("unencryptedstorageresourcecount")(ec2), "unencryptedStorageResourceCount")
    crit = {"Findings": [account_level("S3.1", "PASSED", "us-east-1"), account_level("S3.1", "NOT_AVAILABLE", "eu-west-1")]}
    assert_not_evaluated(loader("criticalopenfindingscount")(crit), "criticalOpenFindingsCount")


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", POSITIVE_NAMES)
@pytest.mark.parametrize("left_out", [
    {},                                                    # no Resources, no Id
    {"Resources": []},
    {"Resources": [{"Id": 5}]},                            # an Id that is not a string
    {"Resources": [{"Id": ""}], "Id": 7},
], ids=["no-resources", "empty-list", "non-string-id", "empty-id"])
def test_findings_with_no_usable_resource_id_never_merge(loader, name, left_out):
    key, controls = POSITIVE[name]
    passed = [acct(c, "PASSED") for c in controls]           # no Resources: same account and Region as the next one
    not_available = dict(acct(controls[0], "NOT_AVAILABLE"), **left_out)
    out = loader(name)(page(passed + [not_available]))
    assert_not_evaluated(out, key)
    assert "1 of 2 resources not evaluated" in error_text(out)
    # a finding that names its own Id (same Region) is the same resource: PASSED beside NOT_AVAILABLE passes
    both = [dict(acct(c, "PASSED"), Id="finding-" + c) for c in controls] + [dict(acct(controls[0], "NOT_AVAILABLE"), Id="finding-" + controls[0])]
    assert value(loader(name)(page(both)), key) is True


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNT_KEYS))
def test_a_count_with_a_finding_of_no_usable_id_left_out_is_not_zero(loader, name):
    key, controls = COUNT_KEYS[name]
    base = [acct(c, "PASSED") for c in controls]
    out = loader(name)(page(base + [acct(controls[0], "NOT_AVAILABLE")]))
    assert_not_evaluated(out, key)


# --- critical findings are named ----------------------------------------------------------------

def critical(control, title, resource="AWS::::Account:000000000000", region="us-east-1", standard="std-a"):
    f = sh(control, "FAILED", region=region, resource=resource)
    f.update({"Id": "finding/" + standard + "/" + control + "/" + resource, "Title": title,
              "Severity": {"Label": "CRITICAL"},
              "Remediation": {"Recommendation": {"Text": "Synthetic remediation text.",
                                                 "Url": "https://docs.example.com/" + control}}})
    return f


def crit_out(loader, findings, token=None):
    return loader("criticalopenfindingscount")(page(findings, token))


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_a_critical_failure_is_named_in_the_result_reasons_and_recommendations(loader):
    out = crit_out(loader, [critical("IAM.6", "Synthetic root hardware MFA title"), sh("S3.1", "PASSED")])
    tr = out["transformedResponse"]
    assert tr["criticalOpenFindingsCount"] is False
    assert tr["openCriticalFindings"] == 1
    assert tr["openCriticalFindingsDetail"] == [{
        "controlId": "IAM.6", "title": "Synthetic root hardware MFA title", "resource": "AWS::::Account:000000000000",
        "region": "us-east-1", "account": "000000000000", "remediation": "Synthetic remediation text.",
        "remediationUrl": "https://docs.example.com/IAM.6"}]
    evaluation = out["additionalInfo"]["evaluation"]
    assert evaluation["failReasons"] == [
        "1 open critical findings",
        "IAM.6: Synthetic root hardware MFA title (resource: AWS::::Account:000000000000, region: us-east-1, "
        "account: 000000000000)"]
    assert evaluation["recommendations"] == ["IAM.6: Synthetic remediation text. https://docs.example.com/IAM.6"]
    assert evaluation["passReasons"] == []


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_the_same_control_from_two_standards_is_named_once_and_says_so(loader):
    out = crit_out(loader, [critical("IAM.6", "Title A", standard="std-a"), critical("IAM.6", "Title B", standard="std-b")])
    tr = out["transformedResponse"]
    assert tr["openCriticalFindings"] == 2
    assert [d["controlId"] for d in tr["openCriticalFindingsDetail"]] == ["IAM.6"]
    assert out["additionalInfo"]["evaluation"]["failReasons"][-1].startswith("A control failing on the same resource")
    assert len(out["additionalInfo"]["evaluation"]["recommendations"]) == 1


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_findings_with_no_resource_id_are_never_merged(loader):
    findings = []
    for i, res in enumerate([[], None, [{"Id": 5}]]):
        f = critical("IAM.6", "T")
        f["Resources"] = res
        f["Id"] = "finding-" + str(i)
        findings.append(f)
    out = crit_out(loader, findings)
    assert len(out["transformedResponse"]["openCriticalFindingsDetail"]) == 3
    assert not any(r.startswith("A control failing") for r in out["additionalInfo"]["evaluation"]["failReasons"])


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_the_same_control_in_two_accounts_is_two_entries(loader):
    a = critical("IAM.6", "T")
    b = critical("IAM.6", "T", standard="std-b")
    b["AwsAccountId"] = "111111111111"
    out = crit_out(loader, [a, b])
    assert [d["account"] for d in out["transformedResponse"]["openCriticalFindingsDetail"]] == ["000000000000", "111111111111"]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_resource_ids_are_compared_untrimmed(loader):
    a = critical("EC2.1", "T", resource="arn:" + "a" * 400 + "1")
    b = critical("EC2.1", "T", resource="arn:" + "a" * 400 + "2")
    detail = crit_out(loader, [a, b])["transformedResponse"]["openCriticalFindingsDetail"]
    assert len(detail) == 2
    assert len(detail[0]["resource"]) == 200 and detail[0]["resource"].endswith("...")


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_the_detail_is_capped_and_says_so(loader):
    findings = [critical("EC2.1", "Synthetic", resource="res-" + str(i)) for i in range(12)]
    out = crit_out(loader, findings)
    tr = out["transformedResponse"]
    assert tr["openCriticalFindings"] == 12
    assert len(tr["openCriticalFindingsDetail"]) == 10
    assert out["additionalInfo"]["evaluation"]["failReasons"][-1].startswith("More critical findings")
    exact = crit_out(loader, findings[:10])
    assert not exact["additionalInfo"]["evaluation"]["failReasons"][-1].startswith("More critical findings")


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_a_partial_read_still_names_what_it_saw(loader):
    out = crit_out(loader, [critical("IAM.6", "Synthetic")], token="next")
    tr = out["transformedResponse"]
    assert tr["criticalOpenFindingsCount"] is False
    assert tr["openCriticalFindings"] is None
    assert tr["openCriticalFindingsAtLeast"] == 1
    assert [d["controlId"] for d in tr["openCriticalFindingsDetail"]] == ["IAM.6"]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_vendor_text_is_one_line_and_links_are_https_only(loader):
    f = critical("IAM.6", "Line one\n\n\u202eLine\ttwo\u009b")
    f["Remediation"] = {"Recommendation": {"Text": "Fix\r\nit", "Url": "javascript:alert(1)"}}
    g = critical("IAM.7", "T", standard="std-b")
    g["Remediation"] = {"Recommendation": {"Url": "https://docs.example.com/" + "x" * 1000}}
    out = crit_out(loader, [f, g])
    first, second = out["transformedResponse"]["openCriticalFindingsDetail"]
    assert first["title"] == "Line one Line two"
    assert first["remediation"] == "Fix it" and first["remediationUrl"] == ""
    assert second["remediationUrl"] == ""
    assert out["additionalInfo"]["evaluation"]["recommendations"] == ["IAM.6: Fix it"]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_odd_finding_fields_never_break_the_verdict(loader):
    f = critical("IAM.6", None)
    f["Title"] = ["not", "text"]
    f["Resources"] = "not a list"
    f["Remediation"] = {"Recommendation": "not an object"}
    f["Region"] = None
    f["AwsAccountId"] = 7
    out = crit_out(loader, [f])
    tr = out["transformedResponse"]
    assert tr["criticalOpenFindingsCount"] is False
    assert tr["openCriticalFindingsDetail"] == [{"controlId": "IAM.6", "title": "", "resource": "", "region": "",
                                                 "account": "", "remediation": "", "remediationUrl": ""}]
    assert out["additionalInfo"]["evaluation"]["failReasons"][-1] == "IAM.6"
    assert out["additionalInfo"]["evaluation"]["recommendations"] == []


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_a_pass_carries_no_detail(loader):
    out = crit_out(loader, [sh("S3.1", "PASSED")])
    assert out["transformedResponse"]["criticalOpenFindingsCount"] is True
    assert "openCriticalFindingsDetail" not in out["transformedResponse"]
