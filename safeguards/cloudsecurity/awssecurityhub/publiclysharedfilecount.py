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
left unread, or a finding that cannot be read (including a FAILED finding with no resource Id), or a WARNING finding (that resource did not pass but
is not known to fail), the
count is None: when failures were seen, publiclySharedFileCountAtLeast reports how many (a lower bound, never a total).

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


CRITERIA_KEY = "publiclySharedFileCount"
CONTROL_IDS = ['S3.2', 'S3.3']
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
        unreadable = unreadable_findings(findings)
        warnings = 0
        for cid, status, f in judged_findings(findings, CONTROL_IDS):
            if status == "WARNING":
                # A WARNING resource did not pass but is not known to fail: the total cannot be stated.
                warnings = warnings + 1
            if status != "FAILED":
                continue
            rid = resource_id(f)
            if rid is None:
                unreadable = unreadable + 1
            elif rid not in failing:
                failing.append(rid)
        unread = [cid for cid in CONTROL_IDS if cid not in statuses]
        if failing and (next_token or unreadable or unread or warnings):
            # A count from a partial read is a lower bound, never a total.
            gap = ("more findings could not be read" if (next_token or unreadable or unread) else str(warnings)
                   + " finding(s) with status WARNING did not pass but are not known to fail")
            return not_evaluated("At least " + str(len(failing)) + " " + UNIT + " seen, but " + gap
                                 + ", so the total is not known.",
                                 {CRITERIA_KEY: None, CRITERIA_KEY + "AtLeast": len(failing)})
        if unread:
            return not_evaluated(unread_reason(findings, unread), result_none)
        if warnings:
            return not_evaluated(str(warnings) + " finding(s) with status WARNING: those resources did not pass but are not "
                                 "known to fail, so the count is not known.", result_none)
        if next_token:
            return not_evaluated(PAGED_PROBLEM, result_none)
        if unreadable:
            return not_evaluated(UNREADABLE_PROBLEM, result_none)
        scope = scope_of(findings, CONTROL_IDS)
        if failing:
            return build_response({CRITERIA_KEY: len(failing)}, input_summary=scope,
                                  fail_reasons=[str(len(failing)) + " " + UNIT + " (" + ", ".join(CONTROL_IDS)
                                                + " failing)" + scope_text(scope)])
        return build_response({CRITERIA_KEY: 0}, input_summary=scope,
                              pass_reasons=["No " + UNIT + ": " + ", ".join(CONTROL_IDS) + " passing" + scope_text(scope)])
    except Exception as error:
        return not_evaluated(RAISED_PROBLEM, result_none, transformation_errors=[str(error)[:200]])
