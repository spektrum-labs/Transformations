"""Transformation: open and overdue Critical/High vulnerabilities (Windows Defender One-Click, every page read).

Vendor: Microsoft Defender for Endpoint (Defender Vulnerability Management)  |  Category: Endpoint Security
Criteria keys answered: openCriticalVulnerabilitiesCount, openHighSeverityVulnerabilitiesCount,
overdueCriticalHighVulnerabilitiesCount (same keys and meaning as safeguards/epp/crowdstrike-falcon/
isPatchManagementValid.py, so bundles compare Defender and Falcon tenants the same way).

Input: getSoftwareVulnerabilitiesByMachine, GET
https://api.securitycenter.microsoft.com/api/machines/SoftwareVulnerabilitiesByMachine (the "export software
vulnerabilities assessment" JSON API, application permission Vulnerability.Read.All on WindowsDefenderATP),
paged by IS on @odata.nextLink (pagination type "link", dataPath "value"). IS merges the pages into `value`.
Each record is one CVE on one device for one installed software version; the export lists what the device
carries now. Records are de-duplicated on (deviceId, cveId), keeping the earliest firstSeenTimestamp, so one
counted instance is one CVE on one device -- the Falcon Spotlight unit.

Numbers emitted (every key, so each check's evidence shows all of them):
  openCriticalVulnerabilitiesCount         CVE-on-device instances with vulnerabilitySeverityLevel Critical
  openHighSeverityVulnerabilitiesCount     CVE-on-device instances with vulnerabilitySeverityLevel High
  overdueCriticalHighVulnerabilitiesCount  of those, Critical first seen (firstSeenTimestamp) more than 15 days
                                           ago or High more than 30 days ago (CISA BOD 19-02 windows)

Fail closed: anything that is not a complete export read returns every count as None with dataCollection
"error" (Unevaluated): no envelope, a vendor error body, no `value` list, an empty export
(Defender Vulnerability Management has assessed nothing, which is not a measured zero), or, for a Critical/High record, without deviceId, cveId or a readable firstSeenTimestamp.
A record whose vulnerabilitySeverityLevel is not Critical/High/Medium/Low (missing, blank, "None", "null",
unknown) is skipped and counted (recordsWithoutSeverity). When more than 5% are unrated the read is Unevaluated,
because the unrated records may be Critical and a zero from the rest would not be a measured zero.
A read that stopped before the end (IS hit maxPages and set paginationTruncated, an @odata.nextLink is still
present, or a truncated marker) is also None for every key, with dataCollection.errorCode "partial_read", which
the CLI maps to PARTIAL-READ (ours, the read was incomplete) instead of CONN-ERROR. The counts of a partial
read are lower bounds, so they are never graded: no pass and no fail.
An exception while reading the body is Unevaluated the same way: the except path passes api_errors so
dataCollection is "error" and Token-Service records the None as not evaluated, never as Failed.
"""
import json
from datetime import datetime

KEY_CRITICAL = "openCriticalVulnerabilitiesCount"
KEY_HIGH = "openHighSeverityVulnerabilitiesCount"
KEY_OVERDUE = "overdueCriticalHighVulnerabilitiesCount"
CRITICAL_DAYS = 15
HIGH_DAYS = 30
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
    return {KEY_CRITICAL: None, KEY_HIGH: None, KEY_OVERDUE: None}


def unevaluated(problem, validation, error_code=None):
    out = create_response(unevaluated_result(), validation, fail_reasons=[problem], api_errors=[problem],
                          recommendations=["Confirm the One-Click app holds Vulnerability.Read.All (WindowsDefenderATP) "
                                           "with admin consent and that Defender Vulnerability Management is onboarded."])
    if error_code:
        out["additionalInfo"]["dataCollection"]["errorCode"] = error_code
    return out


def parse_seen(value):
    """'2026-09-01 12:00:00.1234567', '2026-09-01T12:00:00Z' or similar -> naive UTC datetime, or None."""
    if not isinstance(value, str) or len(value) < 19:
        return None
    text = value[:19].replace(" ", "T")
    try:
        return datetime.fromisoformat(text)
    except Exception:
        return None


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


def measure(data, now):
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
    instances = {}
    no_severity = 0
    for rec in records:
        if not isinstance(rec, dict):
            return None, "A Defender vulnerability record is not an object.", None
        severity = rec.get("vulnerabilitySeverityLevel")
        # Token-Service stringifies values, so a JSON null arrives as "None"/"null": only a known level is rated.
        sev = severity.strip().lower() if isinstance(severity, str) else ""
        if sev not in ["critical", "high", "medium", "low"]:
            no_severity = no_severity + 1
            continue
        status = rec.get("status")
        if isinstance(status, str) and status.strip().lower() in CLOSED_STATUSES:
            continue
        if sev not in ["critical", "high"]:
            continue
        device = rec.get("deviceId")
        cve = rec.get("cveId")
        seen = parse_seen(rec.get("firstSeenTimestamp"))
        if not isinstance(device, str) or not device or not isinstance(cve, str) or not cve or seen is None:
            return None, "A Critical/High Defender record has no deviceId, cveId or readable firstSeenTimestamp.", None
        ident = device + "|" + cve
        prior = instances.get(ident)
        if prior is None or seen < prior["seen"]:
            instances[ident] = {"sev": sev, "seen": seen, "device": device, "cve": cve}
    critical = 0
    high = 0
    overdue = 0
    devices = {}
    cves = {}
    for ident in instances:
        inst = instances[ident]
        age_days = (now - inst["seen"]).days
        if inst["sev"] == "critical":
            critical = critical + 1
            if age_days > CRITICAL_DAYS:
                overdue = overdue + 1
        else:
            high = high + 1
            if age_days > HIGH_DAYS:
                overdue = overdue + 1
        devices[inst["device"]] = True
        cves[inst["cve"]] = True
    # Unrated records can only hide more findings, so counts from a read with more than 5% unrated are lower
    # bounds, and a lower bound would wrongly pass a threshold criterion such as lessThan 5.
    if no_severity * 20 > len(records):
        return None, (str(no_severity) + " of " + str(len(records)) + " Defender vulnerability records carry no "
                      "recognised vulnerabilitySeverityLevel, too many to rate the export.")
    numbers = {
        KEY_CRITICAL: critical,
        KEY_HIGH: high,
        KEY_OVERDUE: overdue,
        "devicesWithOpenCriticalOrHigh": len(devices),
        "distinctOpenCriticalOrHighCves": len(cves),
        "vulnerabilityRecordsRead": len(records),
        "recordsWithoutSeverity": no_severity,
    }
    return numbers, None, None


def transform(input):
    try:
        data, validation = extract_input(input)
        numbers, problem, code = measure(data, datetime.utcnow())
        if problem:
            return unevaluated(problem, validation, code)
        summary = ("Defender Vulnerability Management export, all pages (" + str(numbers["vulnerabilityRecordsRead"])
                   + " records; open Critical/High on " + str(numbers["devicesWithOpenCriticalOrHigh"]) + " devices): "
                   + str(numbers[KEY_CRITICAL]) + " critical, " + str(numbers[KEY_HIGH]) + " high, "
                   + str(numbers[KEY_OVERDUE]) + " past the BOD 19-02 window (critical > 15 days, high > 30 days)."
                   + (" " + str(numbers["recordsWithoutSeverity"]) + " unrated record(s) not counted."
                      if numbers["recordsWithoutSeverity"] else ""))
        passes = []
        fails = []
        recs = []
        if numbers[KEY_OVERDUE] == 0:
            passes.append(summary)
        else:
            fails.append(summary)
            recs.append("Patch or mitigate the Critical vulnerabilities first seen more than 15 days ago and High more "
                        "than 30 days ago in Defender Vulnerability Management.")
        return create_response(dict(numbers), validation, pass_reasons=passes, fail_reasons=fails,
                               recommendations=recs, input_summary=numbers)
    except Exception as e:
        return create_response(unevaluated_result(), {"status": "error", "errors": [], "warnings": []},
                               fail_reasons=["Transformation error: " + str(e)],
                               api_errors=["Transformation error: " + str(e)],
                               transformation_errors=[str(e)])
