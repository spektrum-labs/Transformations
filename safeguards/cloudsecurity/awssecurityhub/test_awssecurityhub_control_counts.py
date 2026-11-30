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
    assert value(loader(name)(page([sh(control, "PASSED"), sh(control, "WARNING", workflow="SUPPRESSED",
                                                               resource="res-b")])), key) is False


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_compliance_score_skips_suppressed_passes_and_scores_pass_beside_not_available(loader):
    out = loader("compliancepercentage")(page([sh("IAM.1", "PASSED", workflow="SUPPRESSED"), sh("IAM.4", "FAILED"),
                                               sh("S3.1", "PASSED"), sh("S3.1", "NOT_AVAILABLE", resource="res-b"),
                                               sh("EC2.7", "NOT_AVAILABLE"), sh("RDS.3", "PASSED", record="ARCHIVED")]))
    inner = out["transformedResponse"]
    # S3.1 (pass beside NOT_AVAILABLE) passes; IAM.4 fails; IAM.1 (suppressed pass only), EC2.7 and archived RDS.3 are out
    assert (inner["passingControls"], inner["totalControls"], inner["compliancePercentage"]) == (1, 2, 50)


# Judged per resource: FAILED or WARNING means that resource did not pass, NOT_AVAILABLE means it was not evaluated.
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
def test_not_available_beside_a_pass_is_a_pass(loader, name):
    key, controls = PER_RESOURCE[name]
    out = loader(name)(page([sh(c, "PASSED") for c in controls] + [sh(controls[0], "NOT_AVAILABLE", resource="res-b")]))
    assert value(out, key) is True
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(PER_RESOURCE))
def test_not_available_alone_is_not_evaluated(loader, name):
    key, controls = PER_RESOURCE[name]
    out = loader(name)(page([sh(c, "PASSED") for c in controls[1:]] + [sh(controls[0], "NOT_AVAILABLE")]))
    assert_not_evaluated(out, key)
    assert "NOT_AVAILABLE (resource not evaluated) for: " + controls[0] in out["additionalInfo"]["dataCollection"]["errors"][0]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(PER_RESOURCE))
def test_a_control_whose_only_pass_is_suppressed_names_the_suppression(loader, name):
    key, controls = PER_RESOURCE[name]
    out = loader(name)(page([sh(c, "PASSED") for c in controls[1:]] + [sh(controls[0], "PASSED", workflow="SUPPRESSED")]))
    assert_not_evaluated(out, key)
    assert "SUPPRESSED were skipped (not evidence of a pass) for: " + controls[0] in out["additionalInfo"]["dataCollection"]["errors"][0]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(PER_RESOURCE))
def test_a_warning_resource_did_not_pass(loader, name):
    key, controls = PER_RESOURCE[name]
    passing_rest = [sh(c, "PASSED") for c in controls[1:]]
    assert value(loader(name)(page(passing_rest + [sh(controls[0], "WARNING")])), key) is False
    out = loader(name)(page([sh(c, "PASSED") for c in controls] + [sh(controls[0], "WARNING", resource="res-b")]))
    assert value(out, key) is False
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert "WARNING" in out["additionalInfo"]["evaluation"]["failReasons"][0]


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
def test_a_warning_storage_resource_makes_the_count_a_lower_bound(loader):
    key, controls = PER_RESOURCE["unencryptedstorageresourcecount"]
    out = loader("unencryptedstorageresourcecount")(page([sh(c, "PASSED") for c in controls]
                                                         + [sh("EC2.7", "WARNING", resource="res-b"),
                                                            sh("RDS.3", "FAILED", resource="res-c")]))
    inner = out["transformedResponse"]
    assert inner[key] is False and inner["unencryptedResources"] is None and inner["unencryptedResourcesAtLeast"] == 1


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("name", sorted(COUNTS))
def test_a_warning_resource_makes_a_count_unknown(loader, name):
    key, controls = COUNTS[name]
    out = loader(name)(page(passing(controls) + [finding(controls[0], "WARNING", "res-a")]))
    assert_not_evaluated(out, key)
    assert "1 finding(s) with status WARNING" in out["additionalInfo"]["dataCollection"]["errors"][0]
    out = loader(name)(page(passing(controls) + [finding(controls[0], "WARNING", "res-a"),
                                                 finding(controls[0], "FAILED", "res-b")]))
    assert_not_evaluated(out, key)
    assert out["transformedResponse"][key + "AtLeast"] == 1
    assert "1 finding(s) with status WARNING did not pass" in out["additionalInfo"]["dataCollection"]["errors"][0]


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
