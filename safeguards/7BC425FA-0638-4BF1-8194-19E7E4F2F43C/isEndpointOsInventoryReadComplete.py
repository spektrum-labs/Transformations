"""Transformation: isEndpointOsInventoryReadComplete for Windows Defender One-Click.

Vendor: Microsoft Defender for Endpoint  |  Category: Endpoint Security

Lists, for threat advisories' platform checks, the operating systems in the Defender for Endpoint machine inventory
(GET /api/machines). Some advisories affect platforms that get no fix (for example Windows Server 2012 and 2012 R2
after extended security updates end), so a CVE read cannot show them open: the vendor never lists the CVE against an
unsupported build. Token-Service matches osPlatforms against each advisory's no-fix platform list instead.

The key only means that the inventory read was whole: True when every page was read, None (Unevaluated) for an
incomplete or unreadable response. It never reads False.

osPlatforms lists each machine's osPlatform normalised (lower case, spaces, hyphens and underscores removed, so
"WindowsServer2012R2" and "Windows Server 2012 R2" are both "windowsserver2012r2"), unique and sorted.
osPlatformCounts gives the machine count per normalised platform. Every machine in the inventory is counted,
onboarded or not, because an advisory's exposure does not depend on the sensor. A machine with no osPlatform is
counted in unknownPlatformCount. No machines is a measured empty list.

Fail closed: no envelope, a vendor error body, no `value` list, a record that is not an object, or a partial read all
return the key as None with dataCollection "error" and no list. A partial read also carries errorCode "partial_read".
"""
import json
from datetime import datetime

KEY = "isEndpointOsInventoryReadComplete"
PARTIAL_READ = "partial_read"
DROP_CHARACTERS = (" ", "-", "_", "\t")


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
            "dataCollection": {"status": "error" if (api_err_list or transform_err_list) else "success",
                               "errors": api_err_list},
            "validation": {"status": validation.get("status", "unknown"), "errors": validation.get("errors", []),
                           "warnings": validation.get("warnings", [])},
            "transformation": {"status": "error" if transform_err_list else "success", "errors": transform_err_list,
                               "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [],
                           "recommendations": recommendations or [], "additionalFindings": []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "2.0",
                         "transformationId": KEY, "vendor": "Microsoft Defender for Endpoint",
                         "category": "Endpoint Security"},
        },
    }


def unevaluated_result():
    return {KEY: None}


def unevaluated(problem, validation, error_code=None):
    out = create_response(unevaluated_result(), validation, fail_reasons=[problem], api_errors=[problem],
                          recommendations=["Confirm the One-Click app holds Machine.Read.All (WindowsDefenderATP) "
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


def normalised_platform(value):
    """The platform lower-cased with spaces, hyphens and underscores removed, or None when empty."""
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    for ch in DROP_CHARACTERS:
        text = text.replace(ch, "")
    return text or None


def measure(data):
    """Return (numbers, None, None) for a complete inventory read, or (None, problem, errorCode or None)."""
    if not isinstance(data, dict):
        return None, "No Defender machine inventory envelope; nothing to evaluate.", None
    if data.get("error") or data.get("errors"):
        err = data.get("error") or data.get("errors")
        return None, "Defender returned an error for the machine inventory: " + json.dumps(err)[:300], None
    records = data.get("value")
    if not isinstance(records, list):
        return None, "The response is not a Defender machine inventory (no value list).", None
    if has_more_pages(data):
        return None, ("Read " + str(len(records)) + " machines but pagination stopped before the end (page cap hit "
                      "or @odata.nextLink present); a partial inventory is not graded."), PARTIAL_READ
    counts = {}
    unknown = 0
    for rec in records:
        if not isinstance(rec, dict):
            return None, "A Defender machine record is not an object.", None
        platform = normalised_platform(rec.get("osPlatform"))
        if platform is None:
            unknown += 1
            continue
        counts[platform] = counts.get(platform, 0) + 1
    numbers = {
        "osPlatforms": sorted(counts.keys()),
        "osPlatformCounts": counts,
        "machinesRead": len(records),
        "unknownPlatformCount": unknown,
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
            "osPlatforms": numbers["osPlatforms"],
            "osPlatformCounts": numbers["osPlatformCounts"],
            "machinesRead": numbers["machinesRead"],
            "unknownPlatformCount": numbers["unknownPlatformCount"],
        }
        summary = ("Defender for Endpoint machine inventory, all pages (" + str(numbers["machinesRead"])
                   + " machines): " + str(len(numbers["osPlatforms"])) + " operating system platform(s), "
                   + str(numbers["unknownPlatformCount"]) + " machine(s) with no platform.")
        return create_response(result, validation, pass_reasons=[summary], input_summary=numbers)
    except Exception as e:
        return create_response(unevaluated_result(), {"status": "error", "errors": [], "warnings": []},
                               fail_reasons=["Transformation error: " + str(e)[:300]],
                               api_errors=["Transformation error: " + str(e)[:300]],
                               transformation_errors=[str(e)[:300]])
