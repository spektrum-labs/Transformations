"""
Transformation: publiclySharedFileCount
Vendor: AWS Security Hub  |  Category: Cloud Security
Mapping: S3.2 (S3 general purpose buckets should block public read access) and S3.3 (... public write access).
BUCKET-LEVEL: the count is the number of distinct S3 buckets with a FAILED finding for either control. It is
not a count of files, and EBS or RDS snapshots and KMS keys shared publicly are not in this body. S3.8
(bucket-level Block Public Access off) is not counted: a bucket failing only S3.8 is still private when the
account-level block (S3.1) is on.

An integer count read from the getSecurityHubComplianceAWS findings: 0 when every checked control has
a status and none is FAILED.

Not evaluated (None, dataCollection status "error"), never a measured 0: an error body (this
integration's, an HTTP one or an AWS one), an empty, non-JSON or unrecognised body, a findings list
with no PASSED or FAILED status for one of the controls, and an exception. With more pages (NextToken)
left unread, or a finding that cannot be read (including a FAILED finding with no resource Id), the
count is None: when failures were seen, publiclySharedFileCountAtLeast reports how many (a lower bound, never a total).

Which findings count: RecordState ACTIVE only (an ARCHIVED finding is history). A PASSED finding whose
Workflow.Status is SUPPRESSED is skipped: suppression is not evidence of a pass. A suppressed FAILED finding still
counts against the resource. Status is read in any case. Each resource (Region plus the first Resources[].Id, else Region plus the finding's Id, else the finding alone) is judged on its own: an ACTIVE FAILED
finding means that resource did not pass, and a failing resource makes the control FAILED. NOT_AVAILABLE or WARNING (AWS:
information missing, or the check not supported for that configuration) means that resource was not evaluated; a PASSED
finding beside one on the same resource still passes it. A control passes only when every resource with a finding for it
passed: a control with a resource not evaluated and none failing is None, and the reason says how many resources were not
evaluated. A PASSED finding carrying ReasonCode CONFIG_EVALUATIONS_EMPTY (no resource in scope) is a real pass here: with nothing in
scope nothing can fail, so a count of 0 stands (EMPTY_SCOPE_IS_EVIDENCE). A pass names the Regions and accounts of the findings
it rests on (also in inputSummary): Security Hub reports for its own region unless cross-region aggregation is on.
"""

import json
from datetime import datetime

VENDOR = "AWS Security Hub"
CATEGORY = "Cloud Security"
WRAPPER_KEYS = ["api_response", "response", "result", "apiResponse", "Output"]
ERROR_PROBLEM = "The Security Hub call returned an error, so there is nothing to measure."
SHAPE_PROBLEM = "The response carries no Security Hub findings list, so there is nothing to measure."
RAISED_PROBLEM = "The Security Hub response could not be processed, so no verdict can be given."
PAGED_PROBLEM = ("The findings list has more pages (NextToken) that were not read, and nothing on the pages read "
                 "shows a failure, so a pass cannot be shown.")


def parse_body(value):
    """JSON text to an object. Text that is not JSON is None (nothing readable), never an exception."""
    try:
        if isinstance(value, bytes):
            value = value.decode("utf-8")
        if isinstance(value, str):
            return json.loads(value)
    except ValueError:
        return None
    return value


def is_error_body(data):
    """True for an error envelope: this integration's, an HTTP one or an AWS one."""
    if not isinstance(data, dict):
        return False
    if data.get("error") or data.get("errors") or data.get("__type") or data.get("ErrorResponse"):
        return True
    if isinstance(data.get("Error"), dict) and data.get("Error"):
        return True
    for key in ["statusCode", "status_code", "httpStatus", "status"]:
        code = data.get(key)
        if isinstance(code, str) and code.strip().isdigit():
            code = int(code.strip())
        if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
            return True
    return False


def read_findings(input_data):
    """(findings, next_token, problem): the Security Hub GetFindings list, or why there is none."""
    data = parse_body(input_data)
    if isinstance(data, dict) and "data" in data and "validation" in data:
        data = parse_body(data["data"])
    token = None
    for depth in range(5):
        if is_error_body(data):
            return None, None, ERROR_PROBLEM
        token = token or page_token(data)
        if not isinstance(data, dict) or "Findings" in data:
            break
        nxt = None
        for key in WRAPPER_KEYS:
            if isinstance(data.get(key), (dict, list)):
                nxt = data[key]
                break
        if nxt is None:
            break
        data = nxt
    # The loop reads levels 0-4; the page it ends on (level 5 when five wrappers were opened) has its token read here.
    token = token or page_token(data)
    if is_error_body(data):
        return None, None, ERROR_PROBLEM
    if isinstance(data, dict) and isinstance(data.get("Findings"), list):
        return data["Findings"], token, None
    if isinstance(data, list) and data:
        return data, token, None
    return None, None, SHAPE_PROBLEM


def build_response(result, pass_reasons=None, fail_reasons=None, api_errors=None, transformation_errors=None,
                   input_summary=None):
    api_errors = api_errors or []
    transformation_errors = transformation_errors or []
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if api_errors else "success", "errors": api_errors},
            "validation": {"status": "unknown", "errors": [], "warnings": []},
            "transformation": {"status": "error" if transformation_errors else "success",
                               "errors": transformation_errors, "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [],
                           "recommendations": [], "additionalFindings": []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "1.0",
                         "transformationId": TRANSFORM_ID, "vendor": VENDOR, "category": CATEGORY},
        },
    }


def not_evaluated(reason, result, transformation_errors=None):
    """No verdict: the criterion is None and dataCollection is an error, so the evaluator shows Not
    evaluated. The reason is fixed text; the vendor's own error text is never copied into it."""
    return build_response(result, fail_reasons=["Not evaluated: " + reason], api_errors=[reason],
                          transformation_errors=transformation_errors)


def page_token(data):
    """The next-page token of a findings page: NextToken, or nextToken in lower camel case. None when there is none."""
    if isinstance(data, dict):
        return data.get("NextToken") or data.get("nextToken")
    return None


def compliance_of(finding):
    """The Compliance object of a finding: {} when the finding has none, None when it is not an object (unreadable)."""
    comp = finding.get("Compliance")
    if comp is None:
        return {}
    return comp if isinstance(comp, dict) else None


def unreadable_findings(findings):
    """How many list entries cannot be read: an entry that is not an object, or a finding whose Compliance entry is not an object."""
    count = 0
    for f in findings:
        if not isinstance(f, dict) or compliance_of(f) is None:
            count = count + 1
    return count


UNREADABLE_PROBLEM = ("A finding in the list has a Compliance entry that could not be read, and nothing on the "
                      "findings that were read shows a failure, so a pass cannot be shown.")


EMPTY_SCOPE_CODE = "CONFIG_EVALUATIONS_EMPTY"


def workflow_status(finding):
    """The finding's Workflow.Status, trimmed and upper-cased; "" when there is none."""
    wf = finding.get("Workflow")
    return str((wf.get("Status") if isinstance(wf, dict) else None) or "").strip().upper()


def empty_scope(comp):
    """True when Compliance.StatusReasons carries ReasonCode CONFIG_EVALUATIONS_EMPTY: Security Hub's account-level
    PASSED finding for a control that has no resource in scope."""
    reasons = comp.get("StatusReasons")
    if isinstance(reasons, dict):
        reasons = [reasons]
    if not isinstance(reasons, list):
        return False
    for reason in reasons:
        code = reason.get("ReasonCode") if isinstance(reason, dict) else reason
        if isinstance(code, str) and code.strip().upper() == EMPTY_SCOPE_CODE:
            return True
    return False


def judged_findings(findings, control_ids=None):
    """(control id, status, finding) for every readable finding of the controls (every control when None) whose
    RecordState is ACTIVE (absent reads as ACTIVE). A PASSED finding whose Workflow.Status is SUPPRESSED is skipped:
    a suppressed finding is not evidence of a pass. A suppressed FAILED finding is kept: suppressing it does not fix
    the resource. Status is trimmed and upper-cased; NOT_AVAILABLE and WARNING are returned so callers can tell them
    from silence. A PASSED finding that carries ReasonCode CONFIG_EVALUATIONS_EMPTY (no resource in scope) is returned
    as EMPTY_SCOPE unless the file sets EMPTY_SCOPE_IS_EVIDENCE: it is then no evidence of a pass."""
    out = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        comp = compliance_of(f)
        if comp is None:
            continue
        cid = comp.get("SecurityControlId")
        if control_ids is not None and cid not in control_ids:
            continue
        if str(f.get("RecordState") or "ACTIVE").strip().upper() != "ACTIVE":
            continue
        status = str(comp.get("Status") or "").strip().upper()
        if status == "PASSED" and workflow_status(f) == "SUPPRESSED":
            continue
        if status == "PASSED" and not EMPTY_SCOPE_IS_EVIDENCE and empty_scope(comp):
            status = "EMPTY_SCOPE"
        out.append((cid, status, f))
    return out


def resource_key(finding, position):
    """The resource a finding speaks for, kept apart per Region (an account-level control reports the same
    Resources[].Id in every Region): Region|Resources[0].Id when that is a non-empty string, else Region|the finding's
    own Id, else a key of its own (its position in the list) so a finding with no usable id never merges."""
    region = str(finding.get("Region"))
    res = finding.get("Resources")
    first = res[0] if isinstance(res, list) and res else None
    rid = first.get("Id") if isinstance(first, dict) else None
    if isinstance(rid, str) and rid:
        return region + "|" + rid
    fid = finding.get("Id")
    if isinstance(fid, str) and fid:
        return region + "|" + fid
    return "#" + str(position)


def resource_statuses(findings, control_ids):
    """control id -> {resource key -> the statuses judged for that resource}. Only PASSED, FAILED, NOT_AVAILABLE,
    WARNING and EMPTY_SCOPE are recorded; a finding with any other status says nothing about its resource."""
    out = {}
    position = 0
    for cid, status, f in judged_findings(findings, control_ids):
        position = position + 1
        if status not in ("PASSED", "FAILED", "NOT_AVAILABLE", "WARNING", "EMPTY_SCOPE"):
            continue
        per_control = out.setdefault(cid, {})
        seen = per_control.setdefault(resource_key(f, position), [])
        if status not in seen:
            seen.append(status)
    return out


def unevaluated_resources(findings, control_ids):
    """[(control id, resource key)] for every resource of the controls with judged findings but no PASSED or FAILED
    one: NOT_AVAILABLE or WARNING. An empty-scope finding (no resource in scope) is not a resource."""
    out = []
    per = resource_statuses(findings, control_ids)
    for cid in per:
        for key in per[cid]:
            seen = per[cid][key]
            if "PASSED" not in seen and "FAILED" not in seen and seen != ["EMPTY_SCOPE"]:
                out.append((cid, key))
    return out


def control_status_map(findings, control_ids):
    """Control id -> FAILED when any resource has a FAILED finding. Else PASSED, but only when at least one resource
    has a PASSED finding and every resource that has a judged finding for the control has one (a PASSED beside a
    NOT_AVAILABLE on the same resource is fine). A resource with only NOT_AVAILABLE or WARNING (AWS: information
    missing or the check not supported) was not evaluated: a control with such a resource and no failure is left out
    (not evaluated). An empty-scope finding (no resource in scope) is neither a pass nor a resource left out; a
    control with nothing else is left out too, as is a control with no PASSED or FAILED finding at all."""
    statuses = {}
    per = resource_statuses(findings, control_ids)
    for cid in per:
        passed = 0
        real = 0
        for key in per[cid]:
            seen = per[cid][key]
            if "FAILED" in seen:
                statuses[cid] = "FAILED"
            elif "PASSED" in seen:
                passed = passed + 1
                real = real + 1
            elif seen != ["EMPTY_SCOPE"]:
                real = real + 1
        if cid not in statuses and passed > 0 and passed == real:
            statuses[cid] = "PASSED"
    return statuses


def unread_reason(findings, unread):
    """Why the controls in unread have no verdict: nothing evaluated, some resources not evaluated, no resource in
    scope, NOT_AVAILABLE/WARNING, or suppressed passes only."""
    per = resource_statuses(findings, unread)
    nothing = []
    partial = []
    not_available = []
    empty = []
    for cid in unread:
        resources = per.get(cid, {})
        passed = 0
        real = 0
        empty_here = False
        for key in resources:
            seen = resources[key]
            if "EMPTY_SCOPE" in seen:
                empty_here = True
            if seen == ["EMPTY_SCOPE"]:
                continue
            real = real + 1
            if "PASSED" in seen:
                passed = passed + 1
            elif "NOT_AVAILABLE" in seen or "WARNING" in seen:
                if cid not in not_available:
                    not_available.append(cid)
        if passed == 0:
            nothing.append(cid)
            if empty_here:
                empty.append(cid)
        else:
            partial.append(cid + " (" + str(real - passed) + " of " + str(real) + " resources not evaluated)")
    suppressed = []
    for f in findings:
        comp = compliance_of(f) if isinstance(f, dict) else None
        if not comp or comp.get("SecurityControlId") not in unread:
            continue
        if str(f.get("RecordState") or "ACTIVE").strip().upper() != "ACTIVE":
            continue
        cid = comp.get("SecurityControlId")
        if str(comp.get("Status") or "").strip().upper() == "PASSED" and workflow_status(f) == "SUPPRESSED" and cid not in suppressed:
            suppressed.append(cid)
    reason = ""
    if nothing:
        reason = ("The Security Hub findings carry no PASSED or FAILED status for " + ", ".join(nothing)
                  + ": no resource was evaluated for it in what was returned (a control disabled in Security Hub has no ACTIVE"
                  " finding), so no verdict can be given.")
    if partial:
        reason = (reason + " Not every resource was evaluated for: " + ", ".join(partial)
                  + ", so a pass cannot be shown.").strip()
    if not_available:
        reason = reason + " NOT_AVAILABLE or WARNING (resource not evaluated) for: " + ", ".join(not_available) + "."
    if empty:
        reason = (reason + " The control had no resource in scope (" + EMPTY_SCOPE_CODE + ": a PASSED finding with nothing to "
                  "evaluate is not evidence of a pass) for: " + ", ".join(empty) + ".")
    if suppressed:
        reason = (reason + " PASSED findings with Workflow.Status SUPPRESSED were skipped (not evidence of a pass) for: "
                  + ", ".join(suppressed) + ".")
    return reason


def scope_of(findings, control_ids):
    """The distinct Regions and AwsAccountIds of the findings judged PASSED or FAILED: what a verdict speaks for.
    A NOT_AVAILABLE, WARNING or empty-scope finding is not part of it."""
    regions = []
    accounts = []
    for cid, status, f in judged_findings(findings, control_ids):
        if status not in ("PASSED", "FAILED"):
            continue
        region = f.get("Region")
        account = f.get("AwsAccountId")
        if isinstance(region, str) and region and region not in regions:
            regions.append(region)
        if isinstance(account, str) and account and account not in accounts:
            accounts.append(account)
    return {"regions": sorted(regions), "accounts": sorted(accounts)}


def scope_text(scope):
    return (" (regions: " + (", ".join(scope["regions"]) or "not stated") + "; accounts: "
            + (", ".join(scope["accounts"]) or "not stated") + ")")


CRITERIA_KEY = "publiclySharedFileCount"
CONTROL_IDS = ['S3.2', 'S3.3']
EMPTY_SCOPE_IS_EVIDENCE = True
TRANSFORM_ID = "publiclysharedfilecount"
UNIT = "S3 buckets that allow public access"


def resource_id(finding):
    """The first resource's Id, else the finding's own Id: the unit counted. None when neither is a string."""
    res = finding.get("Resources")
    first = res[0] if isinstance(res, list) and res else None
    rid = first.get("Id") if isinstance(first, dict) else None
    if not isinstance(rid, str) or not rid:
        rid = finding.get("Id")
    return rid if isinstance(rid, str) and rid else None


def transform(input):
    result_none = {CRITERIA_KEY: None}
    try:
        findings, next_token, problem = read_findings(input)
        if problem is not None:
            return not_evaluated(problem, result_none)
        statuses = control_status_map(findings, CONTROL_IDS)
        failing = []
        skipped = unevaluated_resources(findings, CONTROL_IDS)
        unreadable = unreadable_findings(findings)
        for cid, status, f in judged_findings(findings, CONTROL_IDS):
            if status != "FAILED":
                continue
            rid = resource_id(f)
            if rid is None:
                unreadable = unreadable + 1
            elif rid not in failing:
                failing.append(rid)
        unread = [cid for cid in CONTROL_IDS if cid not in statuses]
        if failing and (next_token or unreadable or unread):
            # A count from a partial read is a lower bound, never a total.
            return not_evaluated("At least " + str(len(failing)) + " " + UNIT + " seen, but more findings could not be "
                                 "read, so the total is not known.",
                                 {CRITERIA_KEY: None, CRITERIA_KEY + "AtLeast": len(failing)})
        if unread:
            return not_evaluated(unread_reason(findings, unread), result_none)
        if next_token:
            return not_evaluated(PAGED_PROBLEM, result_none)
        if unreadable:
            return not_evaluated(UNREADABLE_PROBLEM, result_none)
        scope = scope_of(findings, CONTROL_IDS)
        # A failing count covers evaluated resources only: say how many were left out as not evaluated. A count of 0
        # never gets here with one left out (the control would not be PASSED), so it is never a false pass.
        scope["notEvaluated"] = len(skipped)
        note = (" [" + str(len(skipped)) + " resource(s) not evaluated (NOT_AVAILABLE or WARNING), not counted]"
                if skipped else "")
        if failing:
            return build_response({CRITERIA_KEY: len(failing)}, input_summary=scope,
                                  fail_reasons=[str(len(failing)) + " " + UNIT + " (" + ", ".join(CONTROL_IDS)
                                                + " failing)" + scope_text(scope) + note])
        return build_response({CRITERIA_KEY: 0}, input_summary=scope,
                              pass_reasons=["No " + UNIT + ": " + ", ".join(CONTROL_IDS) + " passing" + scope_text(scope) + note])
    except Exception as error:
        return not_evaluated(RAISED_PROBLEM, result_none, transformation_errors=[str(error)[:200]])
