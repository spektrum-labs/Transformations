"""Amazon GuardDuty checks. Shapes follow the GuardDuty API reference (ListDetectors, GetDetector,
GetFindingsStatistics) and the Integration-Service workflow outputs {"detectorIds": [...], "detectors": [...],
"findingStatisticsByDetector": [...]}. Every fixture is synthetic; nothing calls AWS.

Every check runs twice: on the plain interpreter and in the production RestrictedPython sandbox replica
(tools/restricted_sandbox.py), which is what Token-Service executes."""
import importlib.util
import json
import pathlib

import pytest

HERE = pathlib.Path(__file__).resolve().parent
DET = "0" * 31 + "a"

try:
    import RestrictedPython  # noqa: F401  the sandbox replica needs it
    MODES = ["plain", "sandbox"]
except ImportError:
    MODES = ["plain"]

# Keys served by the integration definition (one lowercase file each) and the two kept, unserved files.
SERVED = ["isGuardDutyEnabled", "isAdminAuditLoggingEnabled", "isIAMLoggingEnabled", "isDNSConfigured",
          "isS3ProtectionEnabled", "isRDSProtectionEnabled", "isKubernetesAuditLoggingEnabled",
          "isMalwareProtectionEnabled", "isAttackPathEnabled", "criticalOpenFindingsCount"]
KEPT = ["isRuntimeMonitoringEnabled", "highSeverityOpenFindingsCount"]
FEATURE_CHECKS = ["isAdminAuditLoggingEnabled", "isIAMLoggingEnabled", "isDNSConfigured", "isS3ProtectionEnabled",
                  "isRDSProtectionEnabled", "isKubernetesAuditLoggingEnabled", "isMalwareProtectionEnabled",
                  "isAttackPathEnabled"]


def path_for(key):
    lower = HERE / (key.lower() + ".py")
    return lower if key in SERVED else HERE / (key + ".py")


def _module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load(key, mode="plain"):
    path = path_for(key)
    if mode == "sandbox":
        sandbox = _module(HERE.parents[2] / "tools" / "restricted_sandbox.py", "awsguardduty_sandbox_" + key)
        return sandbox.load(path.read_text(), path.name)["transform"]
    return _module(path, "awsguardduty_" + key).transform


@pytest.fixture(params=MODES)
def mode(request):
    return request.param


def value(out, key):
    return out["transformedResponse"][key]


def collection(out):
    return out["additionalInfo"]["dataCollection"]["status"]


def reasons(out):
    ev = out["additionalInfo"]["evaluation"]
    return " ".join(ev["passReasons"] + ev["failReasons"] + out["additionalInfo"]["transformation"]["errors"])


ERR_IS = {"error": True, "statusCode": 403, "message": "Forbidden"}
ERR_ENVELOPE = {"status": "error", "statusCode": 403, "message": "AccessDeniedException"}
AWS_DENIED = {"__type": "AccessDeniedException", "message": "not authorized to perform: guardduty:ListDetectors"}
THROTTLED = {"__type": "TooManyRequestsException", "message": "Rate exceeded"}
RATE_LIMITED = {"throttled": True, "errorType": "rate_limited", "retryAfterSeconds": 5}
STEP_ERROR = {"stepError": True, "errorSummary": "HTTP 403"}
REFUSED = {"vendorErrorAsResponse": {"kind": "permission", "requiredScopes": ["guardduty:GetDetector"]}}
EMPTYISH = [{}, None, "{}", "", "null", [], "[]", ERR_IS, ERR_ENVELOPE, AWS_DENIED, THROTTLED, RATE_LIMITED, STEP_ERROR,
            REFUSED, json.dumps(ERR_IS), {"result": {}}, {"apiResponse": ERR_ENVELOPE}, {"data": []},
            "<html>429 Too Many Requests</html>",
            {"detectorIds": "x"}, {"detectorIds": [DET]}, {"detectorIds": [DET], "detectors": [ERR_IS]},
            {"detectorIds": [DET], "detectors": [STEP_ERROR]}, {"detectorIds": [DET], "detectors": [AWS_DENIED]},
            {"detectorIds": [DET], "detectors": []}, {"detectorIds": [], "nextToken": "AAEXAMPLE"},
            {"detectorIds": [DET], "detectors": [{"status": "ENABLED"}], "nextToken": "AAEXAMPLE"},
            {"detectorIds": [DET, DET[:-1] + "b"], "detectors": [{"status": "ENABLED"}]},
            {"detectorIds": [DET], "detectors": [{"status": "PAUSED"}]}]


def feature(name, status, extra=None):
    f = {"name": name, "status": status, "updatedAt": "2026-01-01T00:00:00.000Z"}
    if extra:
        f["additionalConfiguration"] = extra
    return f


def detector(status="ENABLED", features=None, data_sources=None):
    d = {"createdAt": "2026-01-01T00:00:00.000Z", "findingPublishingFrequency": "SIX_HOURS",
         "serviceRole": "arn:aws:iam::111111111111:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty",
         "status": status, "updatedAt": "2026-01-01T00:00:00.000Z", "tags": {}}
    if features is not None:
        d["features"] = features
    if data_sources is not None:
        d["dataSources"] = data_sources
    return d


# The full features[] list GetDetector returns today, in its order, with every plan ON or OFF.
ALL_NAMES = ["CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS", "S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION",
             "RDS_LOGIN_EVENTS", "EKS_RUNTIME_MONITORING", "LAMBDA_NETWORK_LOGS", "RUNTIME_MONITORING"]


def features(on=(), off=(), drop=()):
    out = []
    for name in ALL_NAMES:
        if name in drop:
            continue
        out.append(feature(name, "DISABLED" if name in off else "ENABLED" if (not on or name in on) else "DISABLED"))
    return out


def state(*detectors):
    return {"detectorIds": [DET[:-1] + str(i) for i in range(len(detectors))], "detectors": list(detectors)}


def stats(groups=None, legacy=None, token=None):
    body = {"findingStatistics": {}}
    if groups is not None:
        body["findingStatistics"]["groupedBySeverity"] = [
            {"severity": s, "totalFindings": n, "lastGeneratedAt": "2026-01-01T00:00:00.000Z"} for s, n in groups]
    if legacy is not None:
        body["findingStatistics"]["countBySeverity"] = legacy
    if token:
        body["nextToken"] = token
    return body


def with_stats(det, body):
    out = state(det)
    out["findingStatisticsByDetector"] = [body]
    return out


# A complete, passing body wrapped under a level that carries an error marker: the marker wins.
GOOD = with_stats(detector(features=features()), stats([(2.0, 1)]))
ERROR_WRAPPED = [{"error": True, "errorType": "x", "apiResponse": GOOD}, {"status": "error", "data": GOOD},
                 {"stepError": True, "result": GOOD}]


# ---------------------------------------------------------------- wiring


def test_every_served_file_is_lowercase_and_named_after_its_key():
    for key in SERVED:
        path = HERE / (key.lower() + ".py")
        assert path.exists(), key
        assert 'KEY = "' + key + '"' in path.read_text(), key
    names = {p.name for p in HERE.glob("*.py")}
    for key in SERVED:
        assert key + ".py" not in names or key == key.lower(), key   # no camelCase twin left behind


def test_no_evidence_is_never_an_answer(mode):
    for key in SERVED + KEPT:
        t = load(key, mode)
        for body in EMPTYISH:
            out = t(body)
            assert value(out, key) is None, (key, body)
            assert collection(out) == "error", (key, body)


def test_an_error_marker_on_a_wrapper_level_is_not_read_through(mode):
    """The unchanged, unserved files (KEPT) are not held to this."""
    for key in SERVED:
        t = load(key, mode)
        assert value(t(GOOD), key) is not None, key
        for body in ERROR_WRAPPED:
            out = t(body)
            assert value(out, key) is None, (key, body)
            assert collection(out) == "error", (key, body)


def test_wrappers_and_string_bodies(mode):
    full = state(detector(features=features()))
    for key in FEATURE_CHECKS + ["isGuardDutyEnabled"]:
        t = load(key, mode)
        for body in (full, {"apiResponse": full}, {"result": {"data": full}}, json.dumps(full)):
            assert value(t(body), key) is True, (key, body)


# ---------------------------------------------------------------- isGuardDutyEnabled


def test_enabled(mode):
    t = load("isGuardDutyEnabled", mode)
    key = "isGuardDutyEnabled"
    on = t(state(detector()))
    assert value(on, key) is True and "member accounts" in reasons(on)
    assert value(t(state(detector("DISABLED"))), key) is False
    off = t({"detectorIds": []})
    assert value(off, key) is False
    assert collection(off) == "success"
    assert "no detector" in reasons(off)


# ---------------------------------------------------------------- the one-feature checks

SINGLE = {"isAdminAuditLoggingEnabled": "CLOUD_TRAIL", "isIAMLoggingEnabled": "CLOUD_TRAIL",
          "isDNSConfigured": "DNS_LOGS", "isS3ProtectionEnabled": "S3_DATA_EVENTS",
          "isRDSProtectionEnabled": "RDS_LOGIN_EVENTS", "isMalwareProtectionEnabled": "EBS_MALWARE_PROTECTION"}


def test_single_feature_checks_read_only_their_own_feature(mode):
    for key, name in SINGLE.items():
        t = load(key, mode)
        assert value(t(state(detector(features=features()))), key) is True, key
        off = t(state(detector(features=features(off=(name,)))))
        assert value(off, key) is False, key
        assert collection(off) == "success" and name in reasons(off), key
        # every OTHER feature off: this one still passes
        others = [n for n in ALL_NAMES if n != name]
        assert value(t(state(detector(features=features(off=others)))), key) is True, key
        # the feature not reported at all: not evaluated, never False
        gone = t(state(detector(features=features(drop=(name,)))))
        assert value(gone, key) is None and collection(gone) == "error", key
        assert value(t(state(detector())), key) is None, key   # no features[] at all


def test_feature_checks_are_not_evaluated_without_a_running_detector(mode):
    """isGuardDutyEnabled carries the failure; the other checks are Not evaluated, never a pass or a second fail."""
    for key in FEATURE_CHECKS:
        t = load(key, mode)
        none = t({"detectorIds": []})
        assert value(none, key) is None and collection(none) == "error", key
        assert "isGuardDutyEnabled" in reasons(none), key
        suspended = t(state(detector("DISABLED", features=features())))
        assert value(suspended, key) is None and collection(suspended) == "error", key
        assert "suspended" in reasons(suspended), key


def test_unreadable_or_repeated_feature_status_is_not_an_answer(mode):
    for key, name in SINGLE.items():
        t = load(key, mode)
        odd = [f for f in features() if f["name"] != name] + [feature(name, "PAUSED")]
        assert value(t(state(detector(features=odd))), key) is None, key
        twice = features() + [feature(name, "DISABLED")]
        assert value(t(state(detector(features=twice))), key) is None, key
        assert value(t(state(detector(features=features() + ["junk", None]))), key) is True, key


def test_lowercase_feature_spelling_is_read(mode):
    t = load("isS3ProtectionEnabled", mode)
    lower = [{"name": "s3_data_events", "status": "enabled"}]
    assert value(t(state(detector(features=lower))), "isS3ProtectionEnabled") is True


def test_cloudtrail_checks_say_what_they_do_not_prove(mode):
    for key in ("isAdminAuditLoggingEnabled", "isIAMLoggingEnabled"):
        out = load(key, mode)(state(detector(features=features())))
        found = " ".join(out["additionalInfo"]["evaluation"]["additionalFindings"])
        assert "foundational" in found and "trail of its own" in found, key


def test_more_than_one_detector_is_not_evaluated(mode):
    """One Region, one detector: GuardDuty allows one detector per account and Region, so any other shape is
    Not evaluated, never a pass or a fail."""
    good, bad = detector(features=features()), detector(features=features(off=("RDS_LOGIN_EVENTS",)))
    for key in SERVED:
        t = load(key, mode)
        bodies = [state(good, good), state(good, bad), state(bad, bad),
                  {"detectorIds": [DET, DET], "detectors": [good, good]},               # duplicate id
                  {"detectorIds": [DET, DET], "detectors": [good]},
                  {"detectorIds": [DET], "detectors": [good, good]},                    # two bodies for one id
                  {"detectorIds": [DET], "detectors": [dict(good, detectorId=DET[:-1] + "b")]}]
        for body in bodies:
            body = dict(body, findingStatisticsByDetector=[stats([(2.0, 1)])] * len(body["detectors"]))
            out = t(body)
            assert value(out, key) is None, (key, body)
            assert collection(out) == "error", (key, body)
        assert value(t(with_stats(dict(good, detectorId=DET[:-1] + "0"), stats([(2.0, 1)]))), key) is not None, key


def test_malware_protection_deprecated_data_sources_fallback(mode):
    t = load("isMalwareProtectionEnabled", mode)
    key = "isMalwareProtectionEnabled"
    legacy = {"malwareProtection": {"scanEc2InstanceWithFindings": {"ebsVolumes": {"status": "ENABLED"}}}}
    assert value(t(state(detector(data_sources=legacy))), key) is True
    legacy_off = {"malwareProtection": {"scanEc2InstanceWithFindings": {"ebsVolumes": {"status": "DISABLED"}}}}
    assert value(t(state(detector(data_sources=legacy_off))), key) is False
    # features[] wins over the deprecated block
    assert value(t(state(detector(features=features(off=("EBS_MALWARE_PROTECTION",)), data_sources=legacy))), key) is False
    assert value(t(state(detector(data_sources={"s3Logs": {"status": "ENABLED"}}))), key) is None


def test_new_checks_have_no_deprecated_fallback(mode):
    """Only isMalwareProtectionEnabled reads the deprecated dataSources block (as before); a detector without
    features[] is Not evaluated for every other feature check."""
    legacy = {"cloudTrail": {"status": "ENABLED"}, "dnsLogs": {"status": "ENABLED"}, "flowLogs": {"status": "ENABLED"},
              "s3Logs": {"status": "ENABLED"}, "kubernetes": {"auditLogs": {"status": "ENABLED"}}}
    for key in FEATURE_CHECKS:
        if key == "isMalwareProtectionEnabled":
            continue
        assert value(load(key, mode)(state(detector(data_sources=legacy))), key) is None, key


# ---------------------------------------------------------------- isKubernetesAuditLoggingEnabled


def test_eks_protection_passes_on_audit_logs_or_runtime_monitoring(mode):
    t = load("isKubernetesAuditLoggingEnabled", mode)
    key = "isKubernetesAuditLoggingEnabled"
    eks = ("EKS_AUDIT_LOGS", "EKS_RUNTIME_MONITORING", "RUNTIME_MONITORING")
    for on in eks[:2]:
        assert value(t(state(detector(features=features(off=[n for n in eks if n != on])))), key) is True, on
    all_off = t(state(detector(features=features(off=eks))))
    assert value(all_off, key) is False and collection(all_off) == "success"
    # audit logs not reported, runtime reported off: cannot tell
    assert value(t(state(detector(features=features(off=eks[1:], drop=("EKS_AUDIT_LOGS",))))), key) is None
    # audit logs off, runtime not reported (Region without it): a real False
    assert value(t(state(detector(features=features(off=("EKS_AUDIT_LOGS",), drop=eks[1:])))), key) is False
    # EKS runtime on while audit logs not reported: True
    assert value(t(state(detector(features=features(on=("EKS_RUNTIME_MONITORING",), drop=("EKS_AUDIT_LOGS",))))), key) is True


def eks_addon_runtime(addon_status, audit="DISABLED"):
    out = []
    for f in features(off=("EKS_AUDIT_LOGS", "EKS_RUNTIME_MONITORING")):
        if f["name"] == "EKS_AUDIT_LOGS":
            f = feature("EKS_AUDIT_LOGS", audit)
        if f["name"] == "RUNTIME_MONITORING":
            extra = [{"name": "EC2_AGENT_MANAGEMENT", "status": "ENABLED"}]
            if addon_status is not None:
                extra.append({"name": "EKS_ADDON_MANAGEMENT", "status": addon_status})
            f = feature("RUNTIME_MONITORING", "ENABLED", extra)
        out.append(f)
    return out


def test_runtime_monitoring_counts_for_eks_only_with_the_eks_addon(mode):
    t = load("isKubernetesAuditLoggingEnabled", mode)
    key = "isKubernetesAuditLoggingEnabled"
    # Runtime Monitoring with EKS add-on management on: EKS is covered
    on = t(state(detector(features=eks_addon_runtime("ENABLED"))))
    assert value(on, key) is True and "EKS_ADDON_MANAGEMENT" in reasons(on)
    # Runtime Monitoring for EC2/ECS only (EKS add-on off or not reported), audit logs off: cannot confirm EKS
    for addon in ("DISABLED", None, "BOGUS"):
        assert value(t(state(detector(features=eks_addon_runtime(addon)))), key) is None, addon
    # audit logs on still pass whatever runtime does
    assert value(t(state(detector(features=eks_addon_runtime("DISABLED", audit="ENABLED")))), key) is True
    assert "own independent stream" in " ".join(
        t(state(detector(features=features())))["additionalInfo"]["evaluation"]["additionalFindings"])


# ---------------------------------------------------------------- isAttackPathEnabled


def test_attack_path_is_derived_from_the_three_foundational_sources(mode):
    t = load("isAttackPathEnabled", mode)
    key = "isAttackPathEnabled"
    on = t(state(detector(features=features(off=("S3_DATA_EVENTS", "RUNTIME_MONITORING")))))
    assert value(on, key) is True and "Derived" in reasons(on)
    assert on["additionalInfo"]["transformation"]["inputSummary"]["derived"] is True
    for source in ("CLOUD_TRAIL", "FLOW_LOGS", "DNS_LOGS"):
        off = t(state(detector(features=features(off=(source,)))))
        assert value(off, key) is False and source in reasons(off) and "Derived" in reasons(off), source
        assert value(t(state(detector(features=features(drop=(source,))))), key) is None, source
    # a disabled source beats a missing one
    assert value(t(state(detector(features=features(off=("DNS_LOGS",), drop=("FLOW_LOGS",))))), key) is False


# ---------------------------------------------------------------- finding counts


def test_counts_by_band(mode):
    crit = load("criticalOpenFindingsCount", mode)
    high = load("highSeverityOpenFindingsCount", mode)
    body = with_stats(detector(), stats([(8.0, 3), (9.5, 1), (5.0, 10), (7.0, 2), (9.0, 4)]))
    assert value(crit(body), "criticalOpenFindingsCount") == 5
    assert value(high(body), "highSeverityOpenFindingsCount") == 5
    zero = with_stats(detector(), stats([(2.0, 7), (8.9, 2)]))
    out = crit(zero)
    assert value(out, "criticalOpenFindingsCount") == 0 and collection(out) == "success"
    assert value(crit(with_stats(detector(), stats([]))), "criticalOpenFindingsCount") == 0
    legacy = with_stats(detector(), stats(legacy={"8.0": 2, "2.0": 1, "9": "3"}))
    assert value(high(legacy), "highSeverityOpenFindingsCount") == 2
    assert value(crit(legacy), "criticalOpenFindingsCount") == 3
    fail = crit(body)
    assert "5 open Critical" in reasons(fail) and "member accounts" in reasons(fail)


def test_counts_fail_closed(mode):
    for key in ("criticalOpenFindingsCount", "highSeverityOpenFindingsCount"):
        t = load(key, mode)
        assert value(t({"detectorIds": []}), key) is None
        assert value(t(with_stats(detector("DISABLED"), stats([(9.0, 0)]))), key) is None
        assert value(t(with_stats(detector(), stats([(9.0, 1)], token="AAEXAMPLE"))), key) is None
        assert value(t(with_stats(detector(), ERR_IS)), key) is None
        assert value(t(with_stats(detector(), AWS_DENIED)), key) is None
        assert value(t(with_stats(detector(), {"findingStatistics": {}})), key) is None
        assert value(t(with_stats(detector(), stats([(None, 1)]))), key) is None
        assert value(t(with_stats(detector(), stats([(9.0, -1)]))), key) is None
        assert value(t(with_stats(detector(), stats([(9.0, 1.5)]))), key) is None
        assert value(t(state(detector())), key) is None
        two = state(detector(), detector())
        two["findingStatisticsByDetector"] = [stats([(9.0, 1)])]
        assert value(t(two), key) is None


def test_a_full_page_of_severity_groups_may_be_partial(mode):
    """GetFindingsStatistics does not page: with groupBy it returns at most maxResults (100) groups and drops the
    rest without a nextToken (seen live with maxResults 1 and 2). 100 groups is therefore Not evaluated."""
    t = load("criticalOpenFindingsCount", mode)
    key = "criticalOpenFindingsCount"
    many = [(i / 10.0, 1) for i in range(100)]                             # 0.0 .. 9.9
    assert value(t(with_stats(detector(), stats(many))), key) is None
    assert value(t(with_stats(detector(), stats(many[:99]))), key) == 9    # 9.0 .. 9.8


def test_a_repeated_severity_group_is_not_counted_twice(mode):
    t = load("criticalOpenFindingsCount", mode)
    assert value(t(with_stats(detector(), stats([(9.0, 2), (9.0, 2)]))), "criticalOpenFindingsCount") is None


def test_a_severity_outside_0_to_10_or_not_finite_is_not_evaluated(mode):
    t = load("criticalOpenFindingsCount", mode)
    key = "criticalOpenFindingsCount"
    for bad in (float("nan"), float("inf"), float("-inf"), "NaN", "inf", 10.5, -0.5, 1000.0):
        assert value(t(with_stats(detector(), stats([(9.0, 1), (bad, 1)]))), key) is None, bad
        assert value(t(with_stats(detector(), stats(legacy={"9.0": 1, str(bad): 1}))), key) is None, bad
    assert value(t(with_stats(detector(), stats([(10.0, 2), (0.0, 1)]))), key) == 2     # the edges are valid


def test_count_by_severity_must_agree_with_grouped_by_severity(mode):
    t = load("criticalOpenFindingsCount", mode)
    key = "criticalOpenFindingsCount"
    groups = [(9.0, 2), (5.0, 1)]
    assert value(t(with_stats(detector(), stats(groups, legacy={"9.0": 2, "5": 1}))), key) == 2
    for legacy in ({"9.0": 3, "5.0": 1}, {"9.0": 2}, {"9.0": 2, "5.0": 1, "2.0": 4}, {"9.0": 2, "5.0": "x"}, "x"):
        assert value(t(with_stats(detector(), stats(groups, legacy=legacy))), key) is None, legacy


# ---------------------------------------------------------------- kept, unserved checks (unchanged behaviour)


def test_runtime_monitoring_is_unchanged(mode):
    t = load("isRuntimeMonitoringEnabled", mode)
    key = "isRuntimeMonitoringEnabled"
    assert value(t(state(detector(features=features()))), key) is True
    assert value(t(state(detector(features=features(off=("RUNTIME_MONITORING", "EKS_RUNTIME_MONITORING"))))), key) is False
    assert value(t(state(detector())), key) is None
