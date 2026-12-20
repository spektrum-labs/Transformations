"""Transformation: isEndpointAlertReadComplete (CrowdStrike Falcon, alerts combined).

Vendor: CrowdStrike  |  Category: Endpoint Security
Evaluates: which file SHA-256 hashes appear in CrowdStrike endpoint alerts, for threat advisories' hash checks. The
key is True when the alert read is whole, so "a hash is not listed" means something; the hashes (lower case, unique,
sorted, 64 hex characters only) go in the supporting field alertSha256s. Token-Service matches that list against
each advisory's published hashes, so one transform serves every advisory. The supporting field alertProcessChains lists
each alert's parent and process file names as "parent>child" (lower case, folder dropped, unique, sorted, from
parent_details.filename and filename), so an advisory can match behaviour such as w3wp.exe>cmd.exe, which catches
attacks that leave no file hash. It only sees behaviour Falcon raised an alert on, not raw process telemetry.

Input: POST /alerts/combined/alerts/v1 (filter product:'epp'), cursor pages merged by Integration-Service into
resources, with meta.pagination.total. A hash comes from each alert's sha256 field; a value that is not 64 hex
characters is ignored. No alerts is a measured empty list.

Fail closed: anything that is not a whole read (no envelope, vendor errors, no resources list, no numeric total,
a truncated merge, fewer or more records than total, a repeated alert id, or a record without composite_id or id)
returns the key as None with dataCollection "error" and no alertSha256s. A refused scope is reported as
scope_not_granted with requiredScope "Alerts: Read".
"""
import json
from datetime import datetime

KEY = "isEndpointAlertReadComplete"
HEX_DIGITS = "0123456789abcdef"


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
REQUIRED_SCOPE = "Alerts: Read"
SCOPE_PROBLEM = ("SCOPE-NOT-GRANTED: CrowdStrike answered HTTP 403 \"access denied, scope not permitted\" on "
                 "POST /alerts/combined/alerts/v1, so the Falcon API client does not hold Alerts: Read; nothing "
                 "was measured; this is not a posture result.")
SCOPE_RECOMMENDATION = ("In the Falcon console (Support and Resources > API Clients and Keys), edit the existing "
                        "Spektrum API client and add Alerts: Read; the Client ID and Client Secret do not change.")
DEFAULT_RECOMMENDATION = "Confirm the Falcon API client has Alerts: Read."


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
    """(errorCode, problem) when the body is a CrowdStrike refusal rather than alert data, else None."""
    if not isinstance(data, dict):
        return None
    if "vendorErrorAsResponse" in data:
        marker = data.get("vendorErrorAsResponse")
        status = marker.get("status") if isinstance(marker, dict) else None
        body = decoded(marker.get("body")) if isinstance(marker, dict) else None
        errors = body.get("errors") if isinstance(body, dict) else None
        if status == 403 and scope_refused(errors):
            return SCOPE_NOT_GRANTED, SCOPE_PROBLEM
        return VENDOR_REFUSAL, ("CrowdStrike refused the alerts call (handed over by Integration-Service, HTTP "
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


def sha256_value(value):
    """The value lower-cased when it is exactly 64 hex characters, else None."""
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if len(text) != 64:
        return None
    for ch in text:
        if ch not in HEX_DIGITS:
            return None
    return text


def file_name(value):
    """The bare file name lower-cased (any folder path dropped), or None when empty or not a name."""
    if not isinstance(value, str):
        return None
    text = value.strip().lower().replace("/", "\\")
    if "\\" in text:
        text = text.split("\\")[-1]
    text = text.strip()
    if not text or ">" in text or len(text) > 255:
        return None
    return text


def process_chain(parent, child):
    """'parent>child' from two file names, or None unless both are names."""
    p = file_name(parent)
    c = file_name(child)
    if p is None or c is None:
        return None
    return p + ">" + c


def measure(data):
    """Return (numbers, None) for a complete alert read, or (None, problem)."""
    if not isinstance(data, dict):
        return None, "No CrowdStrike alerts response envelope; nothing to evaluate."
    errors = data.get("errors")
    if errors:
        return None, "CrowdStrike alerts returned errors: " + json.dumps(errors)[:300]
    if data.get("error"):
        return None, "The alerts call failed: " + str(data.get("message") or data.get("errorMessage") or "error")[:300]
    resources = data.get("resources")
    meta = data.get("meta")
    pagination = meta.get("pagination") if isinstance(meta, dict) else None
    if not isinstance(resources, list) or not isinstance(pagination, dict):
        return None, "The response is not an alerts envelope (resources list and meta.pagination)."
    total = as_count(pagination.get("total"))
    if total is None:
        return None, "Alerts meta.pagination.total is missing or not a count, so a complete read cannot be shown."
    if is_true(pagination.get("truncated")) or is_true(meta.get("truncated")) or is_true(data.get("truncated")):
        return None, ("Read stopped at the page limit (" + str(len(resources)) + " of " + str(total)
                      + " records); a partial read is not scored.")
    if len(resources) != total:
        return None, "Read " + str(len(resources)) + " of " + str(total) + " alert records; a partial read is not scored."
    hashes = {}
    chains = {}
    alerts_with_hash = 0
    seen_ids = {}
    for rec in resources:
        if not isinstance(rec, dict):
            return None, "An alert record is not an object."
        composite_id = rec.get("composite_id")
        rid = composite_id if isinstance(composite_id, str) and composite_id else None
        if rid is None:
            record_id = rec.get("id")
            rid = record_id if isinstance(record_id, str) and record_id else None
        if rid is None:
            return None, "An alert record has no composite_id or id."
        if rid in seen_ids:
            return None, "Alert " + rid[:40] + " appears twice in the merged pages; the read is not clean."
        seen_ids[rid] = True
        h = sha256_value(rec.get("sha256"))
        if h is not None:
            alerts_with_hash += 1
            hashes[h] = True
        parent = rec.get("parent_details")
        chain = process_chain(parent.get("filename") if isinstance(parent, dict) else None, rec.get("filename"))
        if chain is not None:
            chains[chain] = True
    return {"alertSha256s": sorted(hashes.keys()), "alertProcessChains": sorted(chains.keys()),
            "alertsWithHash": alerts_with_hash,
            "alertsRead": len(resources), "alertsTotal": total}, None


def transform(input):
    try:
        data, validation = extract_input(input)
        refused = refusal(data)
        if refused:
            return unevaluated(refused[1], validation, refused[0])
        numbers, problem = measure(data)
        if problem:
            return unevaluated(problem, validation)
        result = {KEY: True, "alertSha256s": numbers["alertSha256s"],
                  "alertProcessChains": numbers["alertProcessChains"], "alertsRead": numbers["alertsRead"],
                  "alertsWithHash": numbers["alertsWithHash"]}
        summary = ("CrowdStrike endpoint alerts, all pages (" + str(numbers["alertsRead"]) + " of "
                   + str(numbers["alertsTotal"]) + "): " + str(len(numbers["alertSha256s"]))
                   + " unique file hash(es) from " + str(numbers["alertsWithHash"]) + " alert(s); "
                   + str(len(numbers["alertProcessChains"])) + " unique parent>child process chain(s).")
        return create_response(result, validation, pass_reasons=[summary], input_summary=numbers)
    except Exception as e:
        return create_response(unevaluated_result(), {"status": "error", "errors": [], "warnings": []},
                               fail_reasons=["Transformation error: " + str(e)[:300]],
                               transformation_errors=[str(e)[:300]])
