"""Transformation: isEndpointCveReadComplete (CrowdStrike Falcon Spotlight, getCriticalVulnerabilities).

Vendor: CrowdStrike  |  Category: Endpoint Security
Evaluates: which CVEs are open or reopened on CrowdStrike-managed endpoints and servers, for threat advisories. The
key is True when the Spotlight read is whole, so "a CVE is not listed" means something; the CVE ids (cve.id, upper
case, unique, sorted) go in the supporting field openCveIds. Token-Service matches that list against each advisory's
own CVEs, so one transform serves every advisory.

Input: the same Spotlight read the open critical/high count keys use (GET /spotlight/combined/vulnerabilities/v1,
status open or reopen, cve.severity CRITICAL or HIGH, facet=cve), so only critical and high CVEs can be listed.

Fail closed: anything that is not a whole read (no envelope, vendor errors, no resources list, no numeric total,
a truncated merge, fewer or more records than total, a repeated record id, or a record without id, status or cve.id)
returns the key as None with dataCollection "error" and no openCveIds. A refused scope is reported as
scope_not_granted, as in the count keys.
"""
import json
from datetime import datetime

KEY = "isEndpointCveReadComplete"
OPEN_STATUSES = ["open", "reopen"]


def extract_input(input_data):
    """Extract data and validation from input, handling enriched + legacy formats."""
    if isinstance(input_data, bytes):
        try:
            input_data = input_data.decode("utf-8")
        except Exception:
            input_data = ""
    if isinstance(input_data, str):
        try:
            input_data = json.loads(input_data)
        except Exception:
            input_data = {}
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for i in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), dict):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped:
                break
    validation = {"status": "unknown", "errors": [], "warnings": ["Legacy input format - no schema validation performed"]}
    return data, validation


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None, recommendations=None,
                    input_summary=None, api_errors=None, transformation_errors=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if (api_err_list or transform_err_list) else "success",
                               "errors": api_err_list},
            "validation": {"status": validation.get("status", "unknown"), "errors": validation.get("errors", []),
                           "warnings": validation.get("warnings", [])},
            "transformation": {"status": "error" if transform_err_list else "success", "errors": transform_err_list,
                               "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [],
                           "recommendations": recommendations or [], "additionalFindings": []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "2.0",
                         "transformationId": KEY, "vendor": "CrowdStrike", "category": "Endpoint Security"},
        },
    }


def unevaluated_result():
    return {KEY: None}


SCOPE_NOT_GRANTED = "scope_not_granted"
VENDOR_REFUSAL = "vendor_refusal"
REQUIRED_SCOPE = "Vulnerabilities: Read"
SCOPE_PROBLEM = ("SCOPE-NOT-GRANTED: CrowdStrike answered HTTP 403 \"access denied, scope not permitted\" on "
                 "GET /spotlight/combined/vulnerabilities/v1, so the Falcon API client does not hold "
                 "Vulnerabilities: Read (Falcon Spotlight). Nothing was measured; this is not a posture result.")
SCOPE_RECOMMENDATION = ("In the Falcon console (Support and Resources > API Clients and Keys), edit the existing "
                        "Spektrum API client and add Vulnerabilities: Read; the Client ID and Client Secret do not "
                        "change. If Falcon Spotlight is not licensed, tell your Spektrum contact so this check can be "
                        "taken off your requirements.")
DEFAULT_RECOMMENDATION = ("Confirm the Falcon API client has Vulnerabilities: Read and that Falcon Spotlight is "
                          "licensed and assessing hosts.")


def unevaluated(problem, validation, error_code=None):
    recommendation = SCOPE_RECOMMENDATION if error_code == SCOPE_NOT_GRANTED else DEFAULT_RECOMMENDATION
    out = create_response(unevaluated_result(), validation, fail_reasons=[problem], api_errors=[problem],
                          recommendations=[recommendation])
    if error_code:
        collection = out["additionalInfo"]["dataCollection"]
        collection["errorCode"] = error_code
        if error_code == SCOPE_NOT_GRANTED:
            collection["requiredScope"] = REQUIRED_SCOPE
    return out


def decoded(body):
    """A vendor body as an object: dicts as they are, JSON text or bytes parsed, anything else None."""
    if isinstance(body, bytes):
        try:
            body = body.decode("utf-8")
        except Exception:
            return None
    if isinstance(body, str):
        try:
            return json.loads(body)
        except Exception:
            return None
    return body


def scope_refused(errors):
    """True only for CrowdStrike's missing-scope answer: an error with code 403 and "scope not permitted"."""
    if not isinstance(errors, list):
        return False
    for err in errors:
        if not isinstance(err, dict):
            continue
        message = err.get("message")
        if str(err.get("code")) == "403" and isinstance(message, str) and "scope not permitted" in message.lower():
            return True
    return False


def refusal(data):
    """(errorCode, problem) when the body is a CrowdStrike refusal rather than Spotlight data, else None."""
    if not isinstance(data, dict):
        return None
    if "vendorErrorAsResponse" in data:
        marker = data.get("vendorErrorAsResponse")
        status = marker.get("status") if isinstance(marker, dict) else None
        body = decoded(marker.get("body")) if isinstance(marker, dict) else None
        errors = body.get("errors") if isinstance(body, dict) else None
        if status == 403 and scope_refused(errors):
            return SCOPE_NOT_GRANTED, SCOPE_PROBLEM
        return VENDOR_REFUSAL, ("CrowdStrike refused the Spotlight call (handed over by Integration-Service, HTTP "
                                + str(status)[:10] + "); nothing was measured.")
    if scope_refused(data.get("errors")):
        return SCOPE_NOT_GRANTED, SCOPE_PROBLEM
    return None


def as_count(value):
    """A non-negative int from an int or a digit string (stored evidence stringifies numbers), else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def is_true(value):
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def measure(data):
    """Return (numbers, None) for a complete Spotlight read, or (None, problem)."""
    if not isinstance(data, dict):
        return None, "No CrowdStrike Spotlight response envelope; nothing to evaluate."
    errors = data.get("errors")
    if errors:
        return None, "CrowdStrike Spotlight returned errors: " + json.dumps(errors)[:300]
    if data.get("error"):
        return None, "The Spotlight call failed: " + str(data.get("message") or data.get("errorMessage") or "error")[:300]
    resources = data.get("resources")
    meta = data.get("meta")
    pagination = meta.get("pagination") if isinstance(meta, dict) else None
    if not isinstance(resources, list) or not isinstance(pagination, dict):
        return None, "The response is not a Spotlight vulnerabilities envelope (resources list and meta.pagination)."
    total = as_count(pagination.get("total"))
    if total is None:
        return None, "Spotlight meta.pagination.total is missing or not a count, so a complete read cannot be shown."
    if is_true(pagination.get("truncated")) or is_true(meta.get("truncated")) or is_true(data.get("truncated")):
        return None, ("Read stopped at the page limit (" + str(len(resources)) + " of " + str(total)
                      + " records); a partial read is not scored.")
    if len(resources) != total:
        return None, "Read " + str(len(resources)) + " of " + str(total) + " Spotlight records; a partial read is not scored."
    cves = {}
    hosts = {}
    seen_ids = {}
    for rec in resources:
        if not isinstance(rec, dict):
            return None, "A Spotlight record is not an object."
        rid = rec.get("id")
        status = rec.get("status")
        cve = rec.get("cve")
        cve_id = cve.get("id") if isinstance(cve, dict) else None
        if not isinstance(rid, str) or not rid or not isinstance(status, str) or not isinstance(cve_id, str) \
                or not cve_id.strip():
            return None, "A Spotlight record has no id, status or cve.id."
        if rid in seen_ids:
            return None, "Spotlight record " + rid[:40] + " appears twice in the merged pages; the read is not clean."
        seen_ids[rid] = True
        if status.strip().lower() not in OPEN_STATUSES:
            continue
        cves[cve_id.strip().upper()] = True
        hosts[str(rec.get("aid") or "")] = True
    return {"openCveIds": sorted(cves.keys()), "hostsWithOpenCve": len(hosts),
            "spotlightRecordsRead": len(resources), "spotlightTotal": total}, None


def transform(input):
    try:
        data, validation = extract_input(input)
        refused = refusal(data)
        if refused:
            return unevaluated(refused[1], validation, refused[0])
        numbers, problem = measure(data)
        if problem:
            return unevaluated(problem, validation)
        result = {KEY: True, "openCveIds": numbers["openCveIds"], "hostsWithOpenCve": numbers["hostsWithOpenCve"]}
        summary = ("Spotlight, all pages (" + str(numbers["spotlightRecordsRead"]) + " of " + str(numbers["spotlightTotal"])
                   + " critical+high records): " + str(len(numbers["openCveIds"])) + " CVE(s) open on "
                   + str(numbers["hostsWithOpenCve"]) + " host(s).")
        return create_response(result, validation, pass_reasons=[summary], input_summary=numbers)
    except Exception as e:
        return create_response(unevaluated_result(), {"status": "error", "errors": [], "warnings": []},
                               fail_reasons=["Transformation error: " + str(e)[:300]],
                               transformation_errors=[str(e)[:300]])
