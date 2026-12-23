"""Transformation: saasSsoCoveragePercentage - Grip Security, GET /public/users.

Average of Grip's per-identity SSO percentage (gripData.SSOPercentage: the share of an identity's SaaS logins that go
through the identity provider) across identities that use at least one SaaS application. Rounded to one decimal.
No identity with SaaS usage, or no SSOPercentage reported, is not measured (None). An error body, an empty list or a
partial read or a read not reported complete is not measured (None).
"""
import json
from datetime import datetime


def extract_validation(input_data):
    if isinstance(input_data, dict) and "validation" in input_data and isinstance(input_data["validation"], dict):
        return input_data["validation"]
    return {"status": "unknown", "errors": [], "warnings": ["Legacy input format - no schema validation performed"]}


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    """Standardized 5-section transformation response."""
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    response_metadata = {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "2.0"}
    if metadata:
        response_metadata.update(metadata)
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if api_err_list else "success", "errors": api_err_list},
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", []),
            },
            "transformation": {
                "status": "error" if transform_err_list else "success",
                "errors": transform_err_list,
                "inputSummary": input_summary or {},
            },
            "evaluation": {
                "passReasons": pass_reasons or [],
                "failReasons": fail_reasons or [],
                "recommendations": recommendations or [],
                "additionalFindings": additional_findings or [],
            },
            "metadata": response_metadata,
        },
    }


WRAPPERS = ["result", "response", "apiResponse", "api_response", "Output", "data", "_response_data", "items", "results"]
VENDOR = "Grip Security"
CATEGORY = "iam"


def error_in(cur):
    """A short error string when a vendor/IS error body is in hand, else None."""
    if cur.get("errors") or cur.get("error") is True or isinstance(cur.get("error"), (str, dict)):
        detail = cur.get("errors") or cur.get("error") or cur.get("message") or "error"
        return json.dumps(detail)[:300]
    code = cur.get("status_code") or cur.get("statusCode")
    if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
        return "HTTP " + str(code) + ": " + json.dumps(cur.get("message") or cur.get("detail") or "")[:200]
    return None


def raw_body(input):
    # A {data, validation} envelope means Token-Service passed the undrilled response.
    if isinstance(input, dict) and "validation" in input:
        return input.get("data")
    return input


def read_records(input, output_key, record_key):
    """(records, None) for a complete Grip list whose entries carry `record_key`, else (None, problem).

    Grip answers GET /public/saas and GET /public/users with a bare JSON list, read page by page. The workflow step
    hands the list under `output_key` together with paginationStats.<output_key>.paginationTruncated
    (reportPagination), which is the only way a transform can tell a complete list from the first maxPages of a
    longer one. A read flagged truncated by any marker, or whose completeness was never reported (a bare list, a
    step without reportPagination), is not scored. Token-Service may add a wrapper ({"apiResponse": ...}) or hand
    a JSON string.
    """
    cur = raw_body(input)
    truncated = False
    reported = False
    for depth in range(8):
        if isinstance(cur, str):
            try:
                cur = json.loads(cur)
            except Exception:
                return None, "Grip returned text that is not JSON; nothing to evaluate."
        if isinstance(cur, list):
            records = [r for r in cur if isinstance(r, dict)]
            if not records:
                return None, "Grip returned an empty list; nothing to evaluate."
            if len(records) != len(cur) or not all(record_key in r for r in records):
                return None, "The list does not hold Grip " + record_key + " records, so it cannot be scored."
            if truncated:
                return None, "The Grip read was cut off before the end of the list (" + str(len(records)) + " records read); a partial read is not scored."
            if not reported:
                return None, ("The Grip read was not reported complete (paginationStats." + output_key
                              + ".paginationTruncated is missing or not false), so the list cannot be scored.")
            return records, None
        if not isinstance(cur, dict):
            return None, "No Grip list in the response; nothing to evaluate."
        if cur.get("paginationTruncated") is True or cur.get("truncated") is True:
            truncated = True
        stats = cur.get("paginationStats")
        report = stats.get(output_key) if isinstance(stats, dict) else None
        if isinstance(report, dict):
            if report.get("paginationTruncated") is True:
                truncated = True
            elif report.get("paginationTruncated") is False:
                reported = True
        problem = error_in(cur)
        if problem is not None:
            return None, "Grip returned an error instead of the list: " + problem
        nxt = None
        for key in [output_key] + WRAPPERS:
            if key in cur and isinstance(cur.get(key), (dict, list, str)):
                nxt = cur.get(key)
                break
        if nxt is None:
            return None, "No Grip list in the response; nothing to evaluate."
        cur = nxt
    return None, "No Grip list in the response; nothing to evaluate."


def not_measured(key, problem, validation):
    return create_response(
        result={key: None},
        validation=validation,
        fail_reasons=[problem],
        api_errors=[problem],
        metadata={"transformationId": key, "vendor": VENDOR, "category": CATEGORY},
    )


def grip(record):
    g = record.get("gripData")
    return g if isinstance(g, dict) else {}


def as_int(value):
    """An int, or a string of digits as an int; None for anything else (bools included)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def as_pct(value):
    """A number in 0..100 as a float; None for anything else (bools, NaN, out of range, text)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    v = float(value)
    if v != v or v < 0 or v > 100:
        return None
    return v



def transform(input):
    key = "saasSsoCoveragePercentage"
    validation = extract_validation(input)
    users, problem = read_records(input, "users", "gripData")
    if problem is not None:
        return not_measured(key, problem, validation)
    unreadable = [u for u in users if as_int(grip(u).get("numberOfSaas")) is None]
    if unreadable:
        return not_measured(key, str(len(unreadable)) + " of " + str(len(users)) + " identities carry no readable SaaS count, so the population cannot be fixed; not measured.", validation)
    active = [u for u in users if as_int(grip(u).get("numberOfSaas")) > 0]
    if not active:
        return not_measured(key, "No identity uses a SaaS application according to Grip, so SSO coverage cannot be measured.", validation)
    readings = [as_pct(grip(u).get("SSOPercentage")) for u in active]
    values = [v for v in readings if v is not None]
    dropped = len(readings) - len(values)
    if not values:
        return not_measured(key, "Grip reports no SSO percentage in the 0-100 range for any identity with SaaS usage, so coverage cannot be measured.", validation)
    pct = round(sum(values) / len(values), 1)
    full = sum(1 for v in values if v >= 100)
    text = ("Across " + str(len(values)) + " identities with SaaS usage, an average " + str(pct) + "% of SaaS sign-ins go through SSO; " + str(full) + " identities are fully on SSO."
            + (" " + str(dropped) + " identities carried no readable SSO percentage and were left out." if dropped else ""))
    return create_response(
        result={key: pct, "identitiesMeasured": len(values), "identitiesFullyOnSso": full, "identitiesWithoutReadableSso": dropped},
        validation=validation,
        pass_reasons=[text],
        input_summary={"identitiesMeasured": len(values), "identitiesWithoutReadableSso": dropped, "saasSsoCoveragePercentage": pct},
        metadata={"transformationId": key, "vendor": VENDOR, "category": CATEGORY},
    )
