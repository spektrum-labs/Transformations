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


def shared_block(path):
    text = path.read_text()
    start = text.index('"""', 3) + 3
    return text[start:text.index("CRITERIA_KEY = ")]


@pytest.mark.parametrize("name", sorted(COUNTS) + [
    "iscloudtraillogfilevalidationenabled", "isebsencryptionbydefaultenabled", "iss3accountpublicaccessblockenabled",
    "isadminauditloggingenabled", "isunifiedauditloggingenabled", "issensitivedatadiscoveryenabled",
    "isruntimethreatdetectionenabled", "iskubernetesauditloggingenabled",
    "iscontainervulnerabilityscanningenabled", "isscheduledscanningenabled"])
def test_helper_block_matches_the_reference_copy(name):
    assert shared_block(HERE / (name + ".py")) == shared_block(HERE / "isguarddutyenabled.py")
