"""Transformation: isEndpointCveReadComplete — SentinelOne application-management risks.

Vendor: SentinelOne  |  Category: Endpoint Security
Evaluates: which CVEs are open on SentinelOne-managed endpoints and servers, for threat advisories. The key is True
when the risks read is whole, so "a CVE is not listed" means something; the CVE ids (cveId, upper case, unique,
sorted) go in the supporting field openCveIds, with hostsWithOpenCve counting the endpoints carrying them.
Token-Service matches that list against each advisory's own CVEs.

Input: getApplicationRisksList, GET /web/api/v2.1/application-management/risks for the configured scope, severities
CRITICAL and HIGH, cursor pages merged by Integration-Service into data, with SentinelOne's pagination block. Only
critical and high CVEs can be listed. No risks is a measured empty list.

Fail closed: no list, a vendor error, no pagination block or numeric totalItems, a nextCursor left, an IS truncated
marker (the page cap stopped the pager), fewer records than totalItems, or a record without cveId or endpointId
returns the key as None with dataCollection "error" and no openCveIds.
"""

import json
from datetime import datetime

KEY = "isEndpointCveReadComplete"
CRITERIA_KEY = KEY


def extract_input(input_data):
    """Extract data and validation from input, handling enriched + legacy formats."""
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for _ in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), dict):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped:
                break
    validation = {
        "status": "unknown",
        "errors": [],
        "warnings": ["Legacy input format - no schema validation performed"],
    }
    return data, validation


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    """Create the standardized 5-section transformation response."""
    if not isinstance(validation, dict):
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    data_collection_status = "error" if api_err_list else "success"
    transformation_status = "error" if transform_err_list else "success"
    response_metadata = {
        "evaluatedAt": datetime.utcnow().isoformat() + "Z",
        "schemaVersion": "2.0",
    }
    if metadata:
        response_metadata.update(metadata)
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": data_collection_status, "errors": api_err_list},
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", []),
            },
            "transformation": {
                "status": transformation_status,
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


def find_risk_list(obj):
    """(risks, pagination, error) from the getApplicationRisksList response, whatever wrapper Token-Service hands over."""
    cur = obj
    for depth in range(6):
        if isinstance(cur, bytes):
            cur = cur.decode("utf-8", "replace")
        if isinstance(cur, str):
            if not cur.strip():
                return None, None, "The SentinelOne risk list is empty (no body was returned), so it cannot be read."
            try:
                cur = json.loads(cur)
            except Exception:
                # A body cut off in transit arrives as text that stops mid-JSON (IS, Nov 2026).
                return None, None, ("The SentinelOne risk list is not valid JSON (" + str(len(cur))
                                    + " characters; it may have been cut off in transit), so it cannot be read.")
        if isinstance(cur, list):
            return cur, None, None
        if not isinstance(cur, dict):
            return None, None, None
        if cur.get("errors") or cur.get("error") is True:
            detail = cur.get("errors") or cur.get("message") or cur.get("errorMessage") or "error"
            return None, None, "SentinelOne returned an error instead of a risk list: " + json.dumps(detail)[:300]
        if isinstance(cur.get("data"), list):
            pagination = cur.get("pagination")
            return cur["data"], (pagination if isinstance(pagination, dict) else None), None
        nxt = None
        for key in ["result", "response", "apiResponse", "api_response", "Output", "data"]:
            if isinstance(cur.get(key), (dict, list, str)):
                nxt = cur.get(key)
                break
        if nxt is None:
            return None, None, None
        cur = nxt
    return None, None, None


def complete_risk_read(raw):
    """(risks, None) for a complete GET /application-management/risks read, else (None, problem).

    Complete means: a risk list with SentinelOne's pagination block, a numeric totalItems, no
    nextCursor left (every page read), no IS `truncated` marker (maxPages stopped the pager), and
    at least totalItems risks. Anything else is a partial or unreadable read and is not scored.
    """
    risks, pagination, error = find_risk_list(raw)
    if error is not None:
        return None, error
    if risks is None:
        return None, "No SentinelOne risk list in the response; nothing to evaluate."
    if pagination is None:
        return None, "The risk list carries no pagination block, so a complete read cannot be shown."
    total = pagination.get("totalItems")
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        return None, "pagination.totalItems is missing, so a complete read cannot be shown."
    for risk in risks:
        if not isinstance(risk, dict):
            return None, "A SentinelOne risk record is not an object."
    risks = [risk for risk in risks if isinstance(risk, dict)]
    if pagination.get("truncated"):
        return None, ("Read stopped at the page limit (" + str(len(risks)) + " of " + str(total)
                      + " risks); a partial read is not scored.")
    if str(pagination.get("nextCursor") or "").strip() not in ("", "None", "null"):
        return None, ("Only the first page was read (" + str(len(risks)) + " of " + str(total)
                      + " risks; more pages remain); a partial read is not scored.")
    if len(risks) < total:
        return None, "Read " + str(len(risks)) + " of " + str(total) + " risks; a partial read is not scored."
    return risks, None


def unevaluated(problem, validation):
    return create_response({KEY: None}, validation, fail_reasons=[problem], api_errors=[problem],
                           recommendations=["Confirm the SentinelOne API token can read Application Management risks "
                                            "(Vulnerability Management / Singularity Vulnerability) for the configured scope."])


def measure(raw):
    """(numbers, None) for a complete risks read, else (None, problem)."""
    risks, problem = complete_risk_read(raw)
    if problem:
        return None, problem
    cves = {}
    hosts = {}
    for rec in risks:
        cve = rec.get("cveId")
        endpoint = rec.get("endpointId")
        if not isinstance(cve, str) or not cve.strip() or not isinstance(endpoint, str) or not endpoint.strip():
            return None, "A SentinelOne risk record has no cveId or endpointId."
        cves[cve.strip().upper()] = True
        hosts[endpoint.strip()] = True
    return {"openCveIds": sorted(cves.keys()), "hostsWithOpenCve": len(hosts), "riskRecordsRead": len(risks)}, None


def transform(input):
    try:
        data, validation = extract_input(input)
        numbers, problem = measure(data)
        if problem:
            return unevaluated(problem, validation)
        result = {KEY: True, "openCveIds": numbers["openCveIds"], "hostsWithOpenCve": numbers["hostsWithOpenCve"]}
        summary = ("SentinelOne application risks, all pages (" + str(numbers["riskRecordsRead"])
                   + " critical+high records): " + str(len(numbers["openCveIds"])) + " CVE(s) open on "
                   + str(numbers["hostsWithOpenCve"]) + " endpoint(s).")
        return create_response(result, validation, pass_reasons=[summary], input_summary=numbers)
    except Exception as e:
        return create_response({KEY: None}, {"status": "error", "errors": [], "warnings": []},
                               fail_reasons=["Transformation error: " + str(e)[:300]],
                               api_errors=["Transformation error: " + str(e)[:300]],
                               transformation_errors=[str(e)[:300]])
