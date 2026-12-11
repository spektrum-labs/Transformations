"""Transformation: isEndpointCveReadComplete for Windows Defender One-Click.

Vendor: Microsoft Defender for Endpoint (Defender Vulnerability Management)  |  Category: Endpoint Security

Lists, for threat advisories, the CVE ids open on Defender-managed devices at every severity from
getSoftwareVulnerabilitiesByMachine (the export software vulnerabilities assessment JSON API). The key only
means that the export read was whole: True when every page was read, None (Unevaluated) for an incomplete or
unreadable response. It never reads False and does not grade the number of open CVEs.

The open ids are emitted in openCveIds, upper-case, unique and sorted, with hostsWithOpenCve counting the
devices carrying them. Records whose status is fixed, resolved or remediated are not open. Severity is not
inspected, so an unrated record is still listed by its cveId.

Fail closed: no envelope, a vendor error body, no `value` list, an empty export (nothing assessed, which is
not a measured zero), a record without deviceId or cveId, or a partial read all return isEndpointCveReadComplete
as None with dataCollection "error" and no list. A partial read also carries errorCode "partial_read".
An exception while reading the body is Unevaluated the same way, never Failed.
"""
import json
from datetime import datetime

KEY = "isEndpointCveReadComplete"
CLOSED_STATUSES = ["fixed", "resolved", "remediated"]
PARTIAL_READ = "partial_read"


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
            input_data = None
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output", "rawResponse"]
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
            "dataCollection": {"status": "error" if api_err_list else "success", "errors": api_err_list},
            "validation": {"status": validation.get("status", "unknown"), "errors": validation.get("errors", []),
                           "warnings": validation.get("warnings", [])},
            "transformation": {"status": "error" if transform_err_list else "success", "errors": transform_err_list,
                               "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [],
                           "recommendations": recommendations or [], "additionalFindings": []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "2.0",
                         "transformationId": "microsoft_endpoint_vulnerabilities",
                         "vendor": "Microsoft Defender for Endpoint", "category": "Endpoint Security"},
        },
    }


def unevaluated_result():
    return {KEY: None}


def unevaluated(problem, validation, error_code=None):
    out = create_response(unevaluated_result(), validation, fail_reasons=[problem], api_errors=[problem],
                          recommendations=["Confirm the One-Click app holds Vulnerability.Read.All (WindowsDefenderATP) "
                                           "with admin consent and that Defender Vulnerability Management is onboarded."])
    if error_code:
        out["additionalInfo"]["dataCollection"]["errorCode"] = error_code
    return out


def has_more_pages(data):
    link = data.get("@odata.nextLink")
    if isinstance(link, str) and link.strip():
        return True
    if data.get("truncated") is True or data.get("paginationTruncated") is True:
        return True
    envelope = data.get("responseEnvelope")
    if isinstance(envelope, dict) and (envelope.get("truncated") is True or envelope.get("paginationTruncated") is True):
        return True
    pagination = data.get("pagination")
    if isinstance(pagination, dict) and pagination.get("truncated") is True:
        return True
    return False


def measure(data):
    """Return (numbers, None, None) for a complete export read, or (None, problem, errorCode or None)."""
    if not isinstance(data, dict):
        return None, "No Defender vulnerability export envelope; nothing to evaluate.", None
    if data.get("error") or data.get("errors"):
        err = data.get("error") or data.get("errors")
        return None, "Defender returned an error for the vulnerability export: " + json.dumps(err)[:300], None
    records = data.get("value")
    if not isinstance(records, list):
        return None, "The response is not a Defender vulnerability export (no value list).", None
    if has_more_pages(data):
        return None, ("Read " + str(len(records)) + " records but pagination stopped before the end (page cap hit or "
                      "@odata.nextLink present); a partial read is not graded."), PARTIAL_READ
    if not records:
        return None, ("The vulnerability export is empty: Defender Vulnerability Management has assessed no devices, "
                      "which is not a measured zero."), None
    cves = {}
    devices = {}
    for rec in records:
        if not isinstance(rec, dict):
            return None, "A Defender vulnerability record is not an object.", None
        status = rec.get("status")
        if isinstance(status, str) and status.strip().lower() in CLOSED_STATUSES:
            continue
        device = rec.get("deviceId")
        cve = rec.get("cveId")
        if not isinstance(device, str) or not device.strip() or not isinstance(cve, str) or not cve.strip():
            return None, "A Defender vulnerability record has no deviceId or cveId.", None
        cves[cve.strip().upper()] = True
        devices[device] = True
    numbers = {
        "openCveIds": sorted(cves.keys()),
        "hostsWithOpenCve": len(devices),
        "vulnerabilityRecordsRead": len(records),
    }
    return numbers, None, None


def transform(input):
    try:
        data, validation = extract_input(input)
        numbers, problem, code = measure(data)
        if problem:
            return unevaluated(problem, validation, code)
        result = {
            KEY: True,
            "openCveIds": numbers["openCveIds"],
            "hostsWithOpenCve": numbers["hostsWithOpenCve"],
        }
        summary = ("Defender Vulnerability Management export, all pages ("
                   + str(numbers["vulnerabilityRecordsRead"]) + " records): "
                   + str(len(numbers["openCveIds"])) + " CVE(s) open on "
                   + str(numbers["hostsWithOpenCve"]) + " device(s).")
        return create_response(result, validation, pass_reasons=[summary], input_summary=numbers)
    except Exception as e:
        return create_response(unevaluated_result(), {"status": "error", "errors": [], "warnings": []},
                               fail_reasons=["Transformation error: " + str(e)],
                               api_errors=["Transformation error: " + str(e)],
                               transformation_errors=[str(e)])
