"""
Transformation: unprotectedResourcesCount
Vendor: Druva (Data Security Cloud, Enterprise Workloads)  |  Category: Backups
Method: getResourceStatus -> POST /platform/reporting/v1/reports/ewResourceStatus
Evaluates: Count of ACTIVE resources in the Druva Resource Status report whose backupEnabled is not Yes. Every disabled backup set counts. Sets that look retired (an enabled set shares the resourceName, or lastUpdatedTime is more than 30 days older than the newest non-future lastUpdatedTime in the report) are named in additionalFindings only and never change the count: lastUpdatedTime freezes when a set is disabled and resourceName repeats across servers, so neither proves a set is retired. None when the report is missing or lists no resources.
Fails closed: a missing, error or unrecognised body returns None.
"""
import json
from datetime import datetime, timedelta

#: The criteria this file answers. A None among them means "not measured", never "failed".
NONE_MEANS_NOT_EVALUATED = ('unprotectedResourcesCount',)


def criteria_unmeasured(result):
    """True when every criterion this file answers that the result carries is None.

    Token-Service grades a None criterion as FAILED unless additionalInfo.dataCollection.status
    is "error". The status is read per response, so it is set only when no criterion in the
    result was measured; marking a partly measured result would hide the measured ones.
    """
    present = [k for k in NONE_MEANS_NOT_EVALUATED if k in result]
    return len(present) > 0 and all(result[k] is None for k in present)

CRITERIA_KEY = "unprotectedResourcesCount"
FAIL_VALUE = None
STALE_DAYS = 30  # a disabled set this much older than the report's newest sync is named as likely retired
SAMPLE_LIMIT = 10
RECOMMENDATION = "Enable backup on the listed Druva backup sets."


WRAPPER_KEYS = ["api_response", "response", "result", "apiResponse", "Output"]


def extract_input(input_data):
    """Decode the body and unwrap Spektrum envelopes. Undecodable input raises; transform() catches it and fails closed."""
    data = input_data
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    if isinstance(data, str):
        data = json.loads(data)
    if isinstance(data, dict) and "validation" in data and "data" in data and isinstance(data.get("validation"), dict):
        return data["data"], data["validation"]
    if isinstance(data, dict):
        for depth in range(3):
            unwrapped = False
            for key in WRAPPER_KEYS:
                if key in data and isinstance(data.get(key), dict):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped:
                break
    return data, {"status": "unknown", "errors": [], "warnings": []}


def report_records(data):
    """Rows of a Druva Reports API response (POST /platform/reporting/v1/reports/{reportID}).

    Documented envelope: {"data": [...], "lastSyncTimestamp": "...", "filters": {...},
    "nextPageToken": "..."}. Anything else (error envelope, null, unrelated JSON) returns
    None, which every caller treats as NO EVIDENCE.

    This is a legacy-format transform, so Token-Service drills the envelope
    (response -> result -> apiResponse -> Output -> data) before calling it: the body
    normally arrives as the bare "data" row list. Accept that drilled list, and the
    undrilled envelope too.
    """
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if not isinstance(data, dict):
        return None
    rows = data.get("data")
    if not isinstance(rows, list):
        return None
    if "lastSyncTimestamp" not in data:
        return None
    return [r for r in rows if isinstance(r, dict)]


def text(value):
    if value is None:
        return ""
    return str(value).strip()


def parse_time(value):
    """Timestamp to the second, in UTC: a trailing +hh:mm/-hh:mm (or +hhmm) offset is applied; Z, none or anything else is read as UTC.
    strptime is not usable: it imports a module the sandbox refuses."""
    value = text(value)
    try:
        when = datetime.fromisoformat(value[:19]) if len(value) >= 19 else None
    except ValueError:
        return None
    if when is None:
        return None
    rest = value[19:]
    if rest.startswith("."):
        rest = rest.lstrip(".0123456789")
    digits = rest[1:].replace(":", "")
    if rest[:1] in ("+", "-") and len(digits) == 4 and digits.isdigit():
        offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        try:
            when = when - offset if rest[0] == "+" else when + offset
        except OverflowError:  # pushed past year 1 or 9999: this row is untimed, the read is not lost
            return None
    return when


def is_enabled(row):
    return text(row.get("backupEnabled")).lower() == "yes"


def label(row):
    return text(row.get("resourceName")) or text(row.get("backupset")) or "unnamed"


def split_scope(records):
    """Disabled rows -> (in_scope, superseded, stale). in_scope is every disabled row; superseded and stale are
    labels for additionalFindings only and never remove a row from the verdict. Enabled rows are not returned here.

    Superseded: the resourceName (trimmed, case-insensitive) also appears on an enabled row.
    Stale: lastUpdatedTime is more than STALE_DAYS older than the NEWEST timestamp in this report
    (the report's own clock, not today's, so a late sync does not retire everything). Superseded wins
    over stale.
    """
    enabled_names = set(text(r.get("resourceName")).lower() for r in records if is_enabled(r))
    enabled_names.discard("")
    stamps = [parse_time(r.get("lastUpdatedTime")) for r in records]
    now = datetime.utcnow()
    known = [t for t in stamps if t is not None and t <= now]  # a future-dated outlier must not retire every disabled set
    newest = max(known) if known else None
    in_scope = []
    superseded = []
    stale = []
    for i in range(len(records)):
        row = records[i]
        if is_enabled(row):
            continue
        in_scope.append(row)  # fail closed: every disabled set is counted; the rules below only label it for findings
        if text(row.get("resourceName")).lower() in enabled_names:
            superseded.append(row)
        elif newest is not None and stamps[i] is not None and newest - stamps[i] > timedelta(days=STALE_DAYS):
            stale.append(row)
    return in_scope, superseded, stale


def exclusion_findings(superseded, stale):
    findings = []
    if stale:
        findings.append(str(len(stale)) + " disabled backup sets not updated within " + str(STALE_DAYS)
                        + " days of the latest report sync look retired; they are still counted as not backup-enabled. Remove them in Druva if retired. Sample: "
                        + ", ".join([label(r) for r in stale[:SAMPLE_LIMIT]]))
    if superseded:
        findings.append(str(len(superseded)) + " disabled backup sets share a resourceName with an enabled set and may be retired; they are still counted as not backup-enabled (names can repeat across servers, e.g. NAS shares). Sample: "
                        + ", ".join([label(r) for r in superseded[:SAMPLE_LIMIT]]))
    return findings


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, transformation_errors=None, findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "success", "errors": []},
            "validation": {"status": validation.get("status", "unknown"), "errors": validation.get("errors", []), "warnings": validation.get("warnings", [])},
            "transformation": {"status": "error" if (transformation_errors or []) else "success", "errors": transformation_errors or [], "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [], "recommendations": recommendations or [], "additionalFindings": findings or []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "1.0", "transformationId": CRITERIA_KEY, "vendor": "Druva", "category": "Backups"}
        }
    }


def transform_unmarked(input):
    try:
        data, validation = extract_input(input)
        if validation.get("status") == "failed":
            return create_response({CRITERIA_KEY: FAIL_VALUE}, validation, fail_reasons=["Input validation failed"])
        records = report_records(data)
        if records is None:
            return create_response(
                {CRITERIA_KEY: FAIL_VALUE}, validation,
                fail_reasons=["Response is not a Druva Reports API envelope (data + lastSyncTimestamp); nothing was proven"],
                recommendations=[RECOMMENDATION])
        value, summary, reasons, findings = evaluate(records)
        passed = value is not None and value is not False
        return create_response(
            {CRITERIA_KEY: value, **summary}, validation,
            pass_reasons=reasons if passed else [],
            fail_reasons=[] if passed else reasons,
            recommendations=[] if passed else [RECOMMENDATION],
            input_summary=summary, findings=findings)
    except Exception as e:
        return create_response({CRITERIA_KEY: FAIL_VALUE}, None,
                               fail_reasons=["Transformation error: " + str(e)],
                               transformation_errors=[str(e)])


def evaluate(records):
    in_scope, superseded, stale = split_scope(records)
    active = len([r for r in records if is_enabled(r)]) + len(in_scope)
    summary = {"resourcesReported": len(records), "resourcesInScope": active,
               "resourcesLikelyRetiredSuperseded": len(superseded), "resourcesLikelyRetiredStale": len(stale)}
    findings = exclusion_findings(superseded, stale)
    if len(records) == 0:
        return None, summary, ["Druva Resource Status report returned no resources; count not proven"], findings
    return len(in_scope), summary, [str(len(in_scope)) + " of " + str(active) + " active Druva backup sets are not backup-enabled"], findings


def transform(input):
    """transform_unmarked(), with a None criterion reported as not evaluated.

    Token-Service grades a None criterion as FAILED unless additionalInfo.dataCollection.status
    is "error". This file's responses do not set that status, so it is set here, carrying the
    file's own reason for the None.
    """
    out = transform_unmarked(input)
    if not isinstance(out, dict):
        return out
    inner = out.get("transformedResponse", out)
    if not isinstance(inner, dict) or not criteria_unmeasured(inner):
        return out
    info = out.get("additionalInfo")
    info = info if isinstance(info, dict) else {}
    collection = info.get("dataCollection")
    if isinstance(collection, dict) and str(collection.get("status") or "").lower() == "error":
        return out
    evaluation = info.get("evaluation")
    reasons = evaluation.get("failReasons") if isinstance(evaluation, dict) else None
    why = [str(r) for r in reasons if r] if isinstance(reasons, list) else []
    for k in ("reason", "error", "unevaluated"):
        if out.get(k) and str(out.get(k)) not in why:
            why = why + [str(out.get(k))]
    errors = collection.get("errors") if isinstance(collection, dict) else None
    why = why + [str(e) for e in errors if e] if isinstance(errors, list) else why
    marked = dict(collection if isinstance(collection, dict) else {}, status="error",
                  errors=why or ["The response could not answer this check, so it was not evaluated."])
    return dict(out, additionalInfo=dict(info, dataCollection=marked))
