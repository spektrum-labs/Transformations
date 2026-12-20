"""Transformation: isEndpointAlertReadComplete for Windows Defender One-Click.

Vendor: Microsoft Defender for Endpoint  |  Category: Endpoint Security

Lists, for threat advisories' hash checks, the SHA-256 file hashes in Defender for Endpoint alert evidence, from
getAlertsWithEvidence (GET /api/alerts?$expand=evidence). The key only means that the alert read was whole: True
when every page was read, None (Unevaluated) for an incomplete or unreadable response. It never reads False.

The hashes are emitted in alertSha256s, lower case, unique and sorted (64 hex characters only; anything else in a
sha256 field is ignored), with alertsWithHash counting the alerts that carried one. No alerts is a measured empty list.

alertProcessChains lists each Process evidence item's parentProcessFileName and fileName as "parent>child" (lower
case, folder dropped, unique, sorted), so an advisory can match behaviour such as w3wp.exe>cmd.exe, which catches
attacks that leave no file hash. It only sees processes Defender put in an alert's evidence, not raw telemetry.

Fail closed: no envelope, a vendor error body, no `value` list, a record that is not an object, an alert without an
`evidence` list (the $expand was not applied, so hashes cannot be read), or a partial read all return the key as None
with dataCollection "error" and no list. A partial read also carries errorCode "partial_read".
"""
import json
from datetime import datetime

KEY = "isEndpointAlertReadComplete"
HEX_DIGITS = "0123456789abcdef"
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
                          recommendations=["Confirm the One-Click app holds Alert.Read.All (WindowsDefenderATP) "
                                           "with admin consent."])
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
    """Return (numbers, None, None) for a complete alert read, or (None, problem, errorCode or None)."""
    if not isinstance(data, dict):
        return None, "No Defender alert read envelope; nothing to evaluate.", None
    if data.get("error") or data.get("errors"):
        err = data.get("error") or data.get("errors")
        return None, "Defender returned an error for the alert read: " + json.dumps(err)[:300], None
    records = data.get("value")
    if not isinstance(records, list):
        return None, "The response is not a Defender alert read (no value list).", None
    if has_more_pages(data):
        return None, ("Read " + str(len(records)) + " alerts but pagination stopped before the end (page cap hit or "
                      "@odata.nextLink present); a partial read is not graded."), PARTIAL_READ
    hashes = {}
    chains = {}
    alerts_with_hash = 0
    for rec in records:
        if not isinstance(rec, dict):
            return None, "A Defender alert record is not an object.", None
        evidence = rec.get("evidence")
        if not isinstance(evidence, list):
            return None, ("A Defender alert has no evidence list, so the $expand=evidence was not applied "
                          "and its hashes cannot be read."), None
        found = False
        for item in evidence:
            if isinstance(item, dict):
                h = sha256_value(item.get("sha256"))
                if h:
                    hashes[h] = True
                    found = True
                if item.get("entityType") == "Process":
                    chain = process_chain(item.get("parentProcessFileName"), item.get("fileName"))
                    if chain is not None:
                        chains[chain] = True
        if found:
            alerts_with_hash += 1
    numbers = {
        "alertSha256s": sorted(hashes.keys()),
        "alertProcessChains": sorted(chains.keys()),
        "alertsWithHash": alerts_with_hash,
        "alertsRead": len(records),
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
            "alertSha256s": numbers["alertSha256s"],
            "alertProcessChains": numbers["alertProcessChains"],
            "alertsRead": numbers["alertsRead"],
            "alertsWithHash": numbers["alertsWithHash"],
        }
        summary = ("Defender for Endpoint alerts with evidence, all pages ("
                   + str(numbers["alertsRead"]) + " alerts): "
                   + str(len(numbers["alertSha256s"])) + " unique file hash(es) from "
                   + str(numbers["alertsWithHash"]) + " alert(s); "
                   + str(len(numbers["alertProcessChains"])) + " unique parent>child process chain(s).")
        return create_response(result, validation, pass_reasons=[summary], input_summary=numbers)
    except Exception as e:
        return create_response(unevaluated_result(), {"status": "error", "errors": [], "warnings": []},
                               fail_reasons=["Transformation error: " + str(e)],
                               api_errors=["Transformation error: " + str(e)],
                               transformation_errors=[str(e)])
