"""
Transformation: isKubernetesAuditLoggingEnabled
Vendor: Amazon GuardDuty  |  Category: Cloud Security

Integration-Service workflow isKubernetesAuditLoggingEnabled, legs:
  detectorIds <- listGuardDutyDetectors: GET /detector
  detectors   <- getGuardDutyDetector: GET /detector/{detectorId}, one call per detector id
  https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetDetector.html

GuardDuty EKS Protection: True when every detector is ENABLED and at least one of EKS_AUDIT_LOGS
(EKS audit log monitoring), EKS_RUNTIME_MONITORING or RUNTIME_MONITORING is ENABLED (decision:
audit logs OR runtime monitoring). RUNTIME_MONITORING counts only with its EKS_ADDON_MANAGEMENT
ENABLED; on its own it may cover EC2 or ECS only, so it gives Not evaluated. False when none is ENABLED and EKS_AUDIT_LOGS is reported DISABLED.
GuardDuty reads EKS audit logs from its own stream: this does not show the clusters' own
control-plane logging to CloudWatch. One Region and the connected account's detector only.

Fail closed (Not evaluated, never a pass): a failed, refused (401/403), error-shaped, truncated or
unrecognised read; no detector or a suspended detector (isGuardDutyEnabled reports that); a detector
that enables none of the three and does not report EKS_AUDIT_LOGS.
"""

import json
from datetime import datetime, timezone

VENDOR = "Amazon GuardDuty"
CATEGORY = "Cloud Security"
WRAPPERS = ("data", "response", "result", "apiResponse", "Output")
SCOPE_NOTE = ("Only the connected AWS Region and the connected account's own detector are checked; "
              "member accounts of a GuardDuty administrator account are not checked.")


def parse(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    if isinstance(value, str):
        value = json.loads(value) if value.strip() else None
    return value


def unwrap(data, keys):
    """The first dict (under the usual Integration-Service wrappers) that carries one of keys. A level that
    carries an error marker is returned as it is, never descended through, so the caller reports the error
    instead of reading a payload nested under it."""
    for depth in range(6):
        if not isinstance(data, dict):
            return None
        if error_text(data):
            return data
        for key in keys:
            if key in data:
                return data
        nxt = None
        for key in WRAPPERS:
            if isinstance(data.get(key), dict):
                nxt = data[key]
                break
        if nxt is None:
            return None
        data = nxt
    return None


def error_text(body):
    """Why a body is an error, or None. Integration-Service envelopes (error, errorType, stepError,
    throttled, a named refusal) and AWS rest-json error bodies ({"__type": ...}) all count."""
    if not isinstance(body, dict):
        return "not an object"
    if body.get("error") is True or body.get("errorType") or str(body.get("status") or "").lower() in (
            "error", "failure", "failed", "not available"):
        return "Integration-Service error " + str(body.get("statusCode") or "") + ": " + str(
            body.get("message") or body.get("errorMessage") or "")[:200]
    if body.get("stepError") is True or body.get("throttled") is True:
        return "Integration-Service step error: " + str(body.get("errorSummary") or body.get("errorType") or "")[:200]
    if body.get("vendorErrorAsResponse"):
        return "the read was refused (" + str(body.get("vendorErrorAsResponse"))[:160] + ")"
    if body.get("__type"):
        return "AWS error " + str(body.get("__type"))[:120]
    return None


def to_float(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def to_int(value):
    number = to_float(value)
    if number is None or number < 0 or number != int(number):
        return None
    return int(number)


def load_detectors(input):
    """(ids, detectors, problem) from a GuardDuty workflow output:
      detectorIds <- ListDetectors (GET /detector)
      detectors   <- GetDetector, one response per detector id (iterate step)
    ids == [] is a complete answer: there is no detector in the connected Region."""
    legs = unwrap(parse(input), ("detectorIds",))
    if legs is None:
        data = unwrap(parse(input), ("__type", "error", "errorType", "message", "stepError", "throttled",
                                     "vendorErrorAsResponse"))
        problem = error_text(data) if data is not None else None
        return None, None, ("the GuardDuty read failed: " + problem) if problem else "no GuardDuty detector list in the response"
    problem = error_text(legs)
    if problem:
        return None, None, "the GuardDuty read failed: " + problem
    ids = legs.get("detectorIds")
    if not isinstance(ids, list) or not all([isinstance(i, str) and i for i in ids]):
        return None, None, "ListDetectors: unreadable detectorIds"
    if legs.get("nextToken"):
        return None, None, "ListDetectors returned more pages than were read"
    if not ids:
        return [], [], None
    if len(ids) != 1:
        return None, None, ("ListDetectors returned " + str(len(ids)) + " detector ids; GuardDuty allows one detector "
                            "per account and Region, so this answer is not trusted")
    detectors = legs.get("detectors")
    if isinstance(detectors, dict):
        detectors = [detectors]
    if not isinstance(detectors, list):
        return None, None, "GetDetector: not returned"
    if len(detectors) != 1:
        return None, None, "GetDetector: " + str(len(detectors)) + " responses for 1 detector"
    if isinstance(detectors[0], dict) and detectors[0].get("detectorId") not in (None, ids[0]):
        return None, None, "GetDetector: the response is for a different detector than ListDetectors returned"
    for body in detectors:
        problem = error_text(body)
        if problem:
            return None, None, "GetDetector: " + problem
        if str(body.get("status") or "").upper() not in ("ENABLED", "DISABLED"):
            return None, None, "GetDetector: no readable detector status"
    return ids, detectors, None


def is_enabled(detector):
    return str(detector.get("status") or "").upper() == "ENABLED"


def feature_states(detector, names):
    """Statuses (ENABLED/DISABLED) of the named detector features, in the order found."""
    out = []
    features = detector.get("features")
    if not isinstance(features, list):
        return out
    for feature in features:
        if isinstance(feature, dict) and str(feature.get("name") or "").upper() in names:
            out.append(str(feature.get("status") or "").upper())
    return out


def feature_status(detector, name):
    """ENABLED, DISABLED, or None when the detector does not report the feature (or reports it unreadably)."""
    states = feature_states(detector, (name,))
    if len(states) != 1 or states[0] not in ("ENABLED", "DISABLED"):
        return None
    return states[0]


def addon_status(detector, feature_name, addon_name):
    """ENABLED, DISABLED, or None for one additionalConfiguration entry of a detector feature."""
    features = detector.get("features")
    if not isinstance(features, list):
        return None
    out = []
    for feature in features:
        if isinstance(feature, dict) and str(feature.get("name") or "").upper() == feature_name:
            extra = feature.get("additionalConfiguration")
            if isinstance(extra, list):
                for item in extra:
                    if isinstance(item, dict) and str(item.get("name") or "").upper() == addon_name:
                        out.append(str(item.get("status") or "").upper())
    if len(out) != 1 or out[0] not in ("ENABLED", "DISABLED"):
        return None
    return out[0]


def build_response(result, pass_reasons=None, fail_reasons=None, errors=None, summary=None,
                   recommendations=None, findings=None, transform_id=""):
    errors = errors or []
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if errors else "success", "errors": errors},
            "validation": {"status": "unknown", "errors": [], "warnings": []},
            "transformation": {"status": "error" if errors else "success", "errors": errors,
                               "inputSummary": summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [],
                           "recommendations": recommendations or [], "additionalFindings": findings or []},
            "metadata": {"evaluatedAt": datetime.now(timezone.utc).isoformat(), "schemaVersion": "1.0",
                         "transformationId": transform_id, "vendor": VENDOR, "category": CATEGORY},
        },
    }


def detector_not_running(ids, detectors, key, label):
    """A response for no detector or a suspended detector, or None when every detector is ENABLED.
    isGuardDutyEnabled reports that state; this check is then Not evaluated, never a pass or a second failure."""
    if not ids:
        return build_response({key: None}, errors=[
            "GuardDuty has no detector in the connected Region, so " + label + " cannot be read; "
            "isGuardDutyEnabled reports GuardDuty as not enabled"], transform_id=key)
    off = [ids[i] for i in range(len(ids)) if not is_enabled(detectors[i])]
    if off:
        return build_response({key: None}, errors=[
            "GuardDuty detector " + ", ".join(off) + " is suspended (status DISABLED), so " + label +
            " is not running; isGuardDutyEnabled reports the suspended detector"], transform_id=key)
    return None


KEY = "isKubernetesAuditLoggingEnabled"
AUDIT = "EKS_AUDIT_LOGS"
RUNTIME = ("EKS_RUNTIME_MONITORING", "RUNTIME_MONITORING")
EKS_RUNTIME = "EKS_RUNTIME_MONITORING"
GENERAL_RUNTIME = "RUNTIME_MONITORING"
EKS_ADDON = "EKS_ADDON_MANAGEMENT"
LABEL = "EKS Protection (EKS audit log monitoring or Runtime Monitoring)"
NOTE = ("GuardDuty analyses EKS audit logs from its own independent stream; this does not show that the clusters "
        "send their own control-plane audit logs to CloudWatch Logs. Runtime Monitoring needs the GuardDuty agent "
        "on the clusters to see them.")


def transform(input):
    try:
        ids, detectors, problem = load_detectors(input)
        if problem:
            return build_response({KEY: None}, errors=[problem], transform_id=KEY)
        stopped = detector_not_running(ids, detectors, KEY, LABEL)
        if stopped is not None:
            return stopped
        names = (AUDIT,) + RUNTIME
        table = []
        for d in detectors:
            table.append(dict([(n, feature_status(d, n)) for n in names]))
        summary = {"detectors": len(ids), "featureStatus": [
            dict([(n, row[n] if row[n] is not None else "NOT_REPORTED") for n in names]) for row in table]}
        off = []
        missing = []
        unclear = []
        on = []
        for i in range(len(ids)):
            row = table[i]
            enabled = [n for n in (AUDIT, EKS_RUNTIME) if row[n] == "ENABLED"]
            runtime_only = False
            if row[GENERAL_RUNTIME] == "ENABLED":
                if addon_status(detectors[i], GENERAL_RUNTIME, EKS_ADDON) == "ENABLED":
                    enabled.append(GENERAL_RUNTIME + " with " + EKS_ADDON)
                else:
                    runtime_only = True
            if enabled:
                on.append(ids[i] + " (" + ", ".join(enabled) + ")")
            elif runtime_only:
                unclear.append(ids[i])
            elif row[AUDIT] == "DISABLED":
                off.append(ids[i])
            else:
                missing.append(ids[i])
        if unclear:
            return build_response({KEY: None}, errors=[
                "GuardDuty detector " + ", ".join(unclear) + " has " + GENERAL_RUNTIME + " ENABLED but " + EKS_ADDON +
                " is not ENABLED and " + AUDIT + " is not ENABLED, so EKS coverage cannot be confirmed: Runtime "
                "Monitoring may cover EC2 or ECS only"], summary=summary, transform_id=KEY)
        if off:
            return build_response({KEY: False}, fail_reasons=[
                "Neither EKS audit log monitoring (" + AUDIT + ") nor Runtime Monitoring (" + " / ".join(RUNTIME) +
                ") is ENABLED on GuardDuty detector " + ", ".join(off) + ". " + SCOPE_NOTE],
                recommendations=["Enable EKS Protection in the GuardDuty console (Protection plans > EKS Protection), "
                                 "or Runtime Monitoring for EKS."], summary=summary, findings=[NOTE], transform_id=KEY)
        if missing:
            return build_response({KEY: None}, errors=[
                "GuardDuty detector " + ", ".join(missing) + " does not report " + AUDIT +
                " and enables no runtime monitoring; EKS Protection may not be available in this Region"],
                summary=summary, transform_id=KEY)
        return build_response({KEY: True}, pass_reasons=[
            "EKS Protection is ENABLED on GuardDuty detector " + ", ".join(on) + ". " + SCOPE_NOTE],
            summary=summary, findings=[NOTE], transform_id=KEY)
    except Exception as error:
        return build_response({KEY: None}, errors=[str(error)[:300]], transform_id=KEY)
