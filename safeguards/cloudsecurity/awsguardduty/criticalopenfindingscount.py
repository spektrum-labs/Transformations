"""
Transformation: criticalOpenFindingsCount
Vendor: Amazon GuardDuty  |  Category: Cloud Security

Integration-Service workflow criticalOpenFindingsCount, legs:
  detectorIds                 <- listGuardDutyDetectors: GET /detector
  detectors                   <- getGuardDutyDetector: GET /detector/{detectorId}, per detector
  findingStatisticsByDetector <- getGuardDutyFindingStatistics: POST /detector/{detectorId}/findings/statistics
                                 {"findingCriteria": {"criterion": {"service.archived": {"eq": ["false"]}}},
                                  "groupBy": "SEVERITY", "maxResults": 100}, per detector
  https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetFindingsStatistics.html
  Severity bands (GuardDuty user guide): Low 1.0-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0.

The number of open (unarchived) GuardDuty findings with severity 9.0 and above (the Critical band),
summed over the detectors in the connected Region. A GuardDuty administrator account's statistics
include its member accounts' findings. "Open" means not archived: an archived finding is not counted
even if it was never remediated.

Fail closed (Not evaluated, never a pass):
- a failed, refused (401/403), error-shaped or unrecognised read is null, never 0;
- no detector, or a suspended detector, is null: a detector that is not running raises no
  findings, so 0 would prove nothing (isGuardDutyEnabled reports that state);
- a statistics response that may be partial is null. GetFindingsStatistics does not page (nextToken
  is "not supported") and a grouped answer holds at most maxResults (100) groups, silently dropping
  the rest: 100 severity groups, or any nextToken, is null;
- one statistics response per detector, or null.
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


KEY = "criticalOpenFindingsCount"
LOW = 9.0
LABEL = "Critical"
BAND = "9.0 and above"
GROUP_LIMIT = 100


def severity_problem(severity):
    """Why a severity value cannot be trusted, or None. GuardDuty severities run from 0 to 10."""
    if severity is None:
        return "a severity group without a severity"
    if severity != severity or severity < 0 or severity > 10:
        return "severity " + str(severity) + " is outside GuardDuty's 0-10 range"
    return None


def band_count(stats):
    """(count, problem) for one GetFindingsStatistics body."""
    problem = error_text(stats)
    if problem:
        return None, problem
    if stats.get("nextToken"):
        return None, "the statistics response has more pages than were read"
    body = stats.get("findingStatistics")
    if not isinstance(body, dict):
        return None, "no findingStatistics in the response"
    legacy = body.get("countBySeverity")
    if legacy is not None and not isinstance(legacy, dict):
        return None, "unreadable countBySeverity"
    legacy_counts = None
    if isinstance(legacy, dict):
        legacy_counts = {}
        for name in legacy:
            severity = to_float(name)
            count = to_int(legacy[name])
            problem = severity_problem(severity)
            if problem:
                return None, problem
            if count is None:
                return None, "a severity bucket without a count"
            if severity in legacy_counts:
                return None, "severity " + str(severity) + " is listed twice"
            legacy_counts[severity] = count
    grouped = body.get("groupedBySeverity")
    if isinstance(grouped, list):
        if len(grouped) >= GROUP_LIMIT:
            return None, str(len(grouped)) + " severity groups (the page limit), so the statistics may be partial"
        counts = {}
        for group in grouped:
            if not isinstance(group, dict):
                return None, "unreadable severity group"
            severity = to_float(group.get("severity"))
            count = to_int(group.get("totalFindings"))
            problem = severity_problem(severity)
            if problem:
                return None, problem
            if count is None:
                return None, "a severity group without a count"
            if severity in counts:
                return None, "severity " + str(severity) + " is listed twice"
            counts[severity] = count
        if legacy_counts is not None and legacy_counts != counts:
            return None, "groupedBySeverity and countBySeverity disagree"
    elif legacy_counts is not None:
        counts = legacy_counts
    else:
        return None, "no groupedBySeverity or countBySeverity in the response"
    total = 0
    for severity in counts:
        if severity >= LOW:
            total = total + counts[severity]
    return total, None


def transform(input):
    try:
        ids, detectors, problem = load_detectors(input)
        if problem:
            return build_response({KEY: None}, errors=[problem], transform_id=KEY)
        if not ids:
            return build_response({KEY: None}, errors=[
                "GuardDuty has no detector in the connected Region, so it raises no findings there; "
                "zero findings would prove nothing"], transform_id=KEY)
        off = [ids[i] for i in range(len(ids)) if not is_enabled(detectors[i])]
        if off:
            return build_response({KEY: None}, errors=[
                "GuardDuty detector " + ", ".join(off) + " is suspended, so it raises no new findings; "
                "zero findings would prove nothing"], transform_id=KEY)
        legs = unwrap(parse(input), ("detectorIds",))
        stats = legs.get("findingStatisticsByDetector")
        if isinstance(stats, dict):
            stats = [stats]
        if not isinstance(stats, list) or len(stats) != len(ids):
            return build_response({KEY: None}, errors=[
                "GetFindingsStatistics: " + (str(len(stats)) + " responses for " + str(len(ids)) + " detector(s)"
                                            if isinstance(stats, list) else "not returned")], transform_id=KEY)
        total = 0
        for i in range(len(ids)):
            count, problem = band_count(stats[i])
            if problem:
                return build_response({KEY: None}, errors=["GetFindingsStatistics (" + ids[i] + "): " + problem],
                                      transform_id=KEY)
            total = total + count
        summary = {"detectors": len(ids), "openFindingsInBand": total, "severityFrom": LOW}
        where = ("in the connected Region (an administrator account's count includes its member accounts' findings; "
                 "open means not archived)")
        if total:
            return build_response({KEY: total}, fail_reasons=[
                str(total) + " open " + LABEL + " GuardDuty finding(s) (severity " + BAND + ") on detector " +
                ", ".join(ids) + " " + where], summary=summary,
                recommendations=["Investigate and remediate the open " + LABEL + " GuardDuty findings, then archive them."],
                transform_id=KEY)
        return build_response({KEY: 0}, pass_reasons=[
            "No open " + LABEL + " GuardDuty findings (severity " + BAND + ") on enabled detector " + ", ".join(ids) +
            " " + where], summary=summary, transform_id=KEY)
    except Exception as error:
        return build_response({KEY: None}, errors=[str(error)[:300]], transform_id=KEY)
