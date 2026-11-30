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


def build_response(result, pass_reasons=None, fail_reasons=None, api_errors=None, transformation_errors=None):
    api_errors = api_errors or []
    transformation_errors = transformation_errors or []
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if api_errors else "success", "errors": api_errors},
            "validation": {"status": "unknown", "errors": [], "warnings": []},
            "transformation": {"status": "error" if transformation_errors else "success",
                               "errors": transformation_errors, "inputSummary": {}},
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


def control_status_map(findings, control_ids):
    statuses = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        comp = compliance_of(f)
        if comp is None:
            continue
        cid = comp.get("SecurityControlId")
        if cid not in control_ids:
            continue
        status = str(comp.get("Status") or "").upper()
        if status in ("PASSED", "FAILED"):
            prev = statuses.get(cid)
            statuses[cid] = "FAILED" if (status == "FAILED" or prev == "FAILED") else "PASSED"
    return statuses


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
        for f in findings:
            if not isinstance(f, dict) or compliance_of(f) is None:
                continue
            comp = compliance_of(f)
            if comp.get("SecurityControlId") not in CONTROL_IDS or str(comp.get("Status") or "").upper() != "FAILED":
                continue
            rid = resource_id(f)
            if rid is None:
                unreadable = unreadable + 1
            elif rid not in failing:
                failing.append(rid)
        unread = [cid for cid in CONTROL_IDS if cid not in statuses]
        partial = next_token or unreadable or unread
        if failing and partial:
            # A count from a partial read is a lower bound, never a total.
            return not_evaluated("At least " + str(len(failing)) + " " + UNIT + " seen, but more findings could not be "
                                 "read, so the total is not known.",
                                 {CRITERIA_KEY: None, CRITERIA_KEY + "AtLeast": len(failing)})
        if unread:
            return not_evaluated("The Security Hub findings carry no status for " + ", ".join(unread)
                                 + ": not every checked control was evaluated in what was returned, so zero is not "
                                 "evidence that none exist.", result_none)
        if next_token:
            return not_evaluated(PAGED_PROBLEM, result_none)
        if unreadable:
            return not_evaluated(UNREADABLE_PROBLEM, result_none)
        if failing:
            return build_response({CRITERIA_KEY: len(failing)},
                                  fail_reasons=[str(len(failing)) + " " + UNIT + " (" + ", ".join(CONTROL_IDS) + " failing)"])
        return build_response({CRITERIA_KEY: 0}, pass_reasons=["No " + UNIT + ": " + ", ".join(CONTROL_IDS) + " passing"])
    except Exception as error:
        return not_evaluated(RAISED_PROBLEM, result_none, transformation_errors=[str(error)[:200]])
