"""
Transformation: isBackupEnabledForCriticalSystems
Vendor: Druva (Data Security Cloud, Enterprise Workloads)  |  Category: Backups
Method: getResourceStatus -> POST /platform/reporting/v1/reports/ewResourceStatus
Evaluates: True when every critical backup set in the Druva Resource Status report has backupEnabled = Yes.
Druva has no criticality tag, so a set is critical when its backupsetType is a database or hypervisor workload
(MS-SQL, Oracle, SAP HANA, VMware, Hyper-V, Nutanix AHV), or the host label of its resourceName or backupset contains
SQL, ORACLE or HANA, or carries a standalone ORA or DB token (e.g. "PRDSQL01", "app-sql-01", "ora_02", "db3").
False when any critical set is not enabled. A report with no critical set is not measured (None): falling back to
every set would repeat unprotectedResourcesCount. Integration-Service reads every page of the report (cursor
pagination on nextPageToken, up to its page cap) before this runs. When the undrilled envelope still carries a
nextPageToken, a True is not provable and reads None; the drilled row list carries no token, so that guard cannot run there.
Not measured: a missing, error or unrecognised body, an empty report, failed validation or a
transformation error returns None with dataCollection.status "error" (Unevaluated, never graded).
"""
import json
import re
from datetime import datetime

CRITERIA_KEY = "isBackupEnabledForCriticalSystems"
FAIL_VALUE = None
RECOMMENDATION = ("Enable backup on every Druva backup set for a database or hypervisor workload, or remove the "
                  "backup sets of decommissioned servers. Name database dump shares with a SQL or DB token so they are judged.")
# Lower-cased backupsetType values (substring match) that are database or hypervisor workloads.
CRITICAL_TYPES = ["sql", "oracle", "hana", "vmware", "hyper-v", "hyperv", "ahv"]
# Name tests run on the host label (text before the first ".") of each "\\" or "/" segment, so a domain label such as "db" in
# "web01.db.corp.local" never counts. SQL, ORACLE and HANA match anywhere in it ("PRDSQL01", "sqlsrv",
# "SAPHANA"); the short ORA and DB must stand alone, optionally followed by a version ("ora_02", "db3", "ora12c",
# "corp\\db01"), so "orange-fs" and "dbadmin-share" do not count.
CRITICAL_NAME_SUBSTRINGS = ["sql", "oracle", "hana"]
CRITICAL_SHORT_TOKEN_PATTERN = r"(?i)(^|[-_\s\\/:])(ORA|DB)(\d+[A-Za-z]*)?([-_\s\\/:]|$)"


WRAPPER_KEYS = ["api_response", "response", "result", "apiResponse", "Output"]


def extract_input(input_data):
    """Decode the body and unwrap Spektrum envelopes. Undecodable input raises; transform() catches it and fails closed."""
    data = input_data
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    if isinstance(data, str):
        data = json.loads(data)
    if isinstance(data, dict) and "validation" in data and "data" in data and isinstance(data.get("validation"), dict):
        return data["data"], data["validation"]
    if isinstance(data, dict):
        for depth in range(3):
            unwrapped = False
            for key in WRAPPER_KEYS:
                if key in data and isinstance(data.get(key), dict):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped:
                break
    return data, {"status": "unknown", "errors": [], "warnings": []}


def report_records(data):
    """Rows of a Druva Reports API response (POST /platform/reporting/v1/reports/{reportID}).

    Documented envelope: {"data": [...], "lastSyncTimestamp": "...", "filters": {...},
    "nextPageToken": "..."}. Anything else (error envelope, null, unrelated JSON) returns
    None, which every caller treats as NO EVIDENCE.

    This is a legacy-format transform, so Token-Service drills the envelope
    (response -> result -> apiResponse -> Output -> data) before calling it: the body
    normally arrives as the bare "data" row list. Accept that drilled list, and the
    undrilled envelope too.
    """
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if not isinstance(data, dict):
        return None
    rows = data.get("data")
    if not isinstance(rows, list):
        return None
    if "lastSyncTimestamp" not in data:
        return None
    return [r for r in rows if isinstance(r, dict)]


def text(value):
    if value is None:
        return ""
    return str(value).strip()


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, transformation_errors=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    # Value-keyed: the verdict is measured only when the criterion carries a value. None means
    # the body proved nothing (empty, refusal, unrecognised, transform raised) and must not be graded.
    value = result.get(CRITERIA_KEY) if isinstance(result, dict) else None
    measured = value is not None
    not_measured_reasons = transformation_errors or fail_reasons or [CRITERIA_KEY + " could not be measured from the response"]
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "success" if measured else "error", "errors": [] if measured else not_measured_reasons},
            "validation": {"status": validation.get("status", "unknown"), "errors": validation.get("errors", []), "warnings": validation.get("warnings", [])},
            "transformation": {"status": "error" if (transformation_errors or []) else "success", "errors": transformation_errors or [], "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [], "recommendations": recommendations or [], "additionalFindings": []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "1.0", "transformationId": CRITERIA_KEY, "vendor": "Druva", "category": "Backups"}
        }
    }


def transform(input):
    try:
        data, validation = extract_input(input)
        if validation.get("status") == "failed":
            return create_response({CRITERIA_KEY: FAIL_VALUE}, validation, fail_reasons=["Input validation failed"])
        records = report_records(data)
        if records is None:
            return create_response(
                {CRITERIA_KEY: FAIL_VALUE}, validation,
                fail_reasons=["Response is not a Druva Reports API envelope (data + lastSyncTimestamp); nothing was proven"],
                recommendations=[RECOMMENDATION])
        partial = isinstance(data, dict) and bool(text(data.get("nextPageToken")))
        value, summary, reasons = evaluate(records, partial)
        passed = value is not None and value is not False
        return create_response(
            {CRITERIA_KEY: value, **summary}, validation,
            pass_reasons=reasons if passed else [],
            fail_reasons=[] if passed else reasons,
            recommendations=[] if passed else [RECOMMENDATION],
            input_summary=summary)
    except Exception as e:
        return create_response({CRITERIA_KEY: FAIL_VALUE}, None,
                               fail_reasons=["Transformation error: " + str(e)],
                               transformation_errors=[str(e)])


def name_of(record):
    return text(record.get("resourceName")) or text(record.get("backupset"))


def host_labels(name):
    """Host label (text before the first ".") of each "\\" or "/" segment: "corp.local\\SQL01" gives corp and SQL01."""
    return [segment.split(".")[0] for segment in name.replace("/", "\\").split("\\") if segment]


def label_is_critical(label):
    if not label:
        return False
    lowered = label.lower()
    if any(t in lowered for t in CRITICAL_NAME_SUBSTRINGS):
        return True
    return re.search(CRITICAL_SHORT_TOKEN_PATTERN, label) is not None


def name_is_critical(name):
    return any(label_is_critical(label) for label in host_labels(name))


def critical_match(record):
    """'type', 'name' or None: why this backup set counts as a critical workload."""
    set_type = text(record.get("backupsetType")).lower()
    if set_type and any(t in set_type for t in CRITICAL_TYPES):
        return "type"
    for field in ("resourceName", "backupset"):
        if name_is_critical(text(record.get(field))):
            return "name"
    return None


def evaluate(records, partial=False):
    disabled_all = [r for r in records if text(r.get("backupEnabled")).lower() != "yes"]
    critical = []
    by_type = 0
    for r in records:
        why = critical_match(r)
        if why is not None:
            critical.append(r)
            if why == "type":
                by_type += 1
    critical_off = [name_of(r) or "unnamed" for r in critical if text(r.get("backupEnabled")).lower() != "yes"]
    summary = {"resourcesReported": len(records), "resourcesNotBackupEnabled": len(disabled_all),
               "criticalResourcesReported": len(critical), "criticalMatchedByType": by_type,
               "criticalMatchedByName": len(critical) - by_type,
               "criticalResourcesNotBackupEnabled": len(critical_off),
               "criticalResourcesNotBackupEnabledSample": critical_off[:10]}
    if len(records) == 0:
        # An empty Resource Status report lists nothing to judge (same rule as
        # unprotectedResourcesCount on this report): not measured.
        return None, summary, ["Druva Resource Status report returned no resources; nothing was measured"]
    if len(critical) == 0:
        return None, summary, [
            "None of the " + str(len(records)) + " Druva backup sets is a database or hypervisor workload by "
            "backupsetType or by a SQL, ORA, DB or HANA name token; critical systems could not be identified"]
    if len(critical_off) == 0 and partial:
        # A disabled critical set may sit on a page that was not read: only a failure is provable.
        return None, summary, ["Druva Resource Status report is paged (nextPageToken set) and every critical set on "
                               "the page read is enabled; the remaining pages were not read, so nothing was proven"]
    if len(critical_off) == 0:
        return True, summary, ["All " + str(len(critical)) + " critical Druva backup sets (database or hypervisor "
                               "workloads) report backupEnabled = Yes"]
    return False, summary, [str(len(critical_off)) + " of " + str(len(critical)) + " critical Druva backup sets "
                            "(database or hypervisor workloads) do not report backupEnabled = Yes: "
                            + ", ".join(critical_off[:10]) + (" and more" if len(critical_off) > 10 else "")]
