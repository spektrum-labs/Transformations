"""
Transformation: isScheduledScanningEnabled
Vendor: AWS Security Hub  |  Category: Cloud Security
Mapping: Inspector.1, Inspector.2 and Inspector.4 (Amazon Inspector EC2, ECR and Lambda standard scanning should be
enabled) must all pass: Inspector rescans each of these resource types continuously, and a disabled scan type
leaves that type unscanned. They are account-level controls evaluated whatever resources exist; the findings call
reads ACTIVE findings only, so a control with no finding was disabled in Security Hub and makes the key None, unless
another control failed (False). Inspector.3 (Lambda code scanning) is not required: it is a static review of
function code, not a vulnerability rescan of the workload, and it is not offered in every Region.

Evaluates AWS Security Hub control(s) Inspector.1, Inspector.2 and Inspector.4 from the getSecurityHubComplianceAWS
findings. A control fails when it has a FAILED or WARNING finding; the criterion passes only when
every checked control has a PASSED finding and none is failing.

Not evaluated (None, dataCollection status "error"), never False: an error body (this
integration's, an HTTP one or an AWS one), an empty, non-JSON or unrecognised body, a findings
list with no PASSED, FAILED or WARNING status for this control, a findings list with more pages
(NextToken) left unread and no failing control on the pages read, and an exception. A FAILED
finding keeps the verdict False whether or not more pages exist.

The next-page token is read as NextToken or nextToken, on the findings page or on any wrapper around it. A list entry
that is not an object, or a finding whose Compliance entry is not an object, cannot be read: it is skipped without
raising, and a result that rests on the absence of a failure is then None.

Which findings count: RecordState ACTIVE only (an ARCHIVED finding is history). A PASSED finding whose
Workflow.Status is SUPPRESSED is skipped: suppression is not evidence of a pass. A suppressed FAILED or WARNING
finding still counts against the resource. Status is read in any case. Each resource is judged on its own: an ACTIVE
FAILED or WARNING finding means that resource did not pass; NOT_AVAILABLE means that resource was not evaluated and
is left out. A control passes only when every evaluated resource passed and at least one was evaluated; a control
with no evaluated resource is None, with the reason naming it. A pass names the Regions and accounts of the findings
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


NOT_PASSED_TEXT = " (a FAILED or WARNING finding: a resource did not pass)"
UNREADABLE_PROBLEM = ("A finding in the list has a Compliance entry that could not be read, and nothing on the "
                      "findings that were read shows a failure, so a pass cannot be shown.")


def workflow_status(finding):
    """The finding's Workflow.Status, trimmed and upper-cased; "" when there is none."""
    wf = finding.get("Workflow")
    return str((wf.get("Status") if isinstance(wf, dict) else None) or "").strip().upper()


def judged_findings(findings, control_ids=None):
    """(control id, status, finding) for every readable finding of the controls (every control when None) whose
    RecordState is ACTIVE (absent reads as ACTIVE). A PASSED finding whose Workflow.Status is SUPPRESSED is skipped:
    a suppressed finding is not evidence of a pass. A suppressed FAILED or WARNING finding is kept: suppressing it does
    not fix the resource. Status is trimmed and upper-cased; NOT_AVAILABLE is returned so callers can tell it from
    silence."""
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
        out.append((cid, status, f))
    return out


def control_status_map(findings, control_ids):
    """Control id -> FAILED when any judged finding is FAILED or WARNING (that resource did not pass), else PASSED when
    one is PASSED. NOT_AVAILABLE means that resource was not evaluated and is ignored, so a control is PASSED only when
    every evaluated resource passed and at least one was evaluated. A control with no PASSED, FAILED or WARNING finding
    is left out (not evaluated)."""
    statuses = {}
    for cid, status, f in judged_findings(findings, control_ids):
        if status in ("FAILED", "WARNING"):
            statuses[cid] = "FAILED"
        elif status == "PASSED" and cid not in statuses:
            statuses[cid] = "PASSED"
    return statuses


def unread_reason(findings, unread):
    """Why the controls in unread have no verdict: nothing evaluated, NOT_AVAILABLE only, or suppressed passes only."""
    not_available = []
    suppressed = []
    for f in findings:
        comp = compliance_of(f) if isinstance(f, dict) else None
        if not comp or comp.get("SecurityControlId") not in unread:
            continue
        if str(f.get("RecordState") or "ACTIVE").strip().upper() != "ACTIVE":
            continue
        cid = comp.get("SecurityControlId")
        status = str(comp.get("Status") or "").strip().upper()
        if status == "NOT_AVAILABLE" and cid not in not_available:
            not_available.append(cid)
        if status == "PASSED" and workflow_status(f) == "SUPPRESSED" and cid not in suppressed:
            suppressed.append(cid)
    reason = ("The Security Hub findings carry no PASSED, FAILED or WARNING status for " + ", ".join(unread)
              + ": no resource was evaluated for it in what was returned (a control disabled in Security Hub has no ACTIVE"
              " finding), so no verdict can be given.")
    if not_available:
        reason = reason + " NOT_AVAILABLE (resource not evaluated) for: " + ", ".join(not_available) + "."
    if suppressed:
        reason = (reason + " PASSED findings with Workflow.Status SUPPRESSED were skipped (not evidence of a pass) for: "
                  + ", ".join(suppressed) + ".")
    return reason


def scope_of(findings, control_ids):
    """The distinct Regions and AwsAccountIds of the judged findings: what a verdict speaks for."""
    regions = []
    accounts = []
    for cid, status, f in judged_findings(findings, control_ids):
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


CRITERIA_KEY = "isScheduledScanningEnabled"
CONTROL_IDS = ['Inspector.1', 'Inspector.2', 'Inspector.4']
TRANSFORM_ID = "isscheduledscanningenabled"
PASS_TEXT = "All checked controls passing: " + ", ".join(CONTROL_IDS)
FAIL_TEXT = "Failing control(s): "


def transform(input):
    result_none = {CRITERIA_KEY: None}
    try:
        findings, next_token, problem = read_findings(input)
        if problem is not None:
            return not_evaluated(problem, result_none)
        statuses = control_status_map(findings, CONTROL_IDS)
        failed = [cid for cid in CONTROL_IDS if statuses.get(cid) == "FAILED"]
        if failed:
            return build_response({CRITERIA_KEY: False}, fail_reasons=[FAIL_TEXT + ", ".join(failed)
                                                                      + NOT_PASSED_TEXT])
        unread = [cid for cid in CONTROL_IDS if cid not in statuses]
        if unread:
            return not_evaluated(unread_reason(findings, unread), result_none)
        if next_token:
            return not_evaluated(PAGED_PROBLEM, result_none)
        if unreadable_findings(findings):
            return not_evaluated(UNREADABLE_PROBLEM, result_none)
        scope = scope_of(findings, CONTROL_IDS)
        return build_response({CRITERIA_KEY: True}, pass_reasons=[PASS_TEXT + scope_text(scope)], input_summary=scope)
    except Exception as error:
        return not_evaluated(RAISED_PROBLEM, result_none, transformation_errors=[str(error)[:200]])
