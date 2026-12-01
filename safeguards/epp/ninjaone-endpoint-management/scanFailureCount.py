"""scanFailureCount: devices with an OS patch install that FAILED and was not followed by a later INSTALLED of the SAME
patch on the same device. A different patch installing never clears it. An unresolved failure counts for
FAILURE_WINDOW_DAYS (60) after it was recorded: a patch still missing after that fails again on the next scan and
is recorded anew, so the window loses nothing real while failures of superseded cumulative updates stop piling up.
An undated failure always counts. Reads the OS patch-install history
(/v2/queries/os-patch-installs), not the Pending/Failed/Rejected OS Patches report. No readable history (empty,
error, refusal, unrecognised shape) is not evaluated (None), never 0."""
import json
from datetime import datetime, timezone

FAILURE_WINDOW_DAYS = 60
OS_NODE_CLASSES = ("WINDOWS_SERVER", "WINDOWS_WORKSTATION", "MAC", "MAC_SERVER", "LINUX_WORKSTATION", "LINUX_SERVER")


def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for _ in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), (dict, list)):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped or not isinstance(data, dict):
                break
    validation = {
        "status": "unknown",
        "errors": [],
        "warnings": ["Legacy input format - no schema validation performed"],
    }
    return data, validation


def is_error_body(d):
    """True when a dict carries an error marker or an HTTP status of 400 or more."""
    if not isinstance(d, dict):
        return False
    if d.get("error") or d.get("errors") or str(d.get("status", "")).strip().lower() == "error":
        return True
    if str(d.get("resultCode", "")).strip().upper() in ("FAILURE", "ERROR"):
        return True
    for k in ("status", "statusCode", "status_code", "httpStatus"):
        code = d.get(k)
        if isinstance(code, str) and code.strip().isdigit():
            code = int(code.strip())
        if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
            return True
    return False


def wrapper_errored(raw):
    """Walk the same wrappers extract_input strips and report an error marker on any level."""
    d = raw
    if isinstance(d, dict) and "data" in d and "validation" in d:
        d = d["data"]
    for _ in range(4):
        if not isinstance(d, dict):
            return False
        if is_error_body(d):
            return True
        nxt = None
        for key in ["api_response", "response", "result", "apiResponse", "Output"]:
            if key in d and isinstance(d.get(key), (dict, list)):
                nxt = d[key]
                break
        if nxt is None:
            return False
        d = nxt
    return False


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    if validation is None:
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


def transform(input):
    data, validation = extract_input(input)
    data = data if isinstance(data, (dict, list)) else {}

    # records stays None unless the body really carries a record list: an error or refusal body is not history.
    # The history arrives as the report itself, or under "osPatchInstalls" when a workflow merges it beside the
    # device list (a list, or the report object with its own "results"). A merged body can carry the install history
    # and the os-patches report side by side, or an empty filler in any slot, so every slot present is read and the
    # history is all of their records together: a failure in one slot is never dropped because another slot holds
    # rows, and an INSTALLED of the same patch in one slot still clears a FAILED in another. scanFailureCount counts
    # devices (a set), so a record repeated across slots cannot inflate it.
    records = None
    history_part = None
    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        candidates = []
        for k in ("osPatchInstalls", "results", "data"):
            v = data.get(k)
            if k == "osPatchInstalls" and isinstance(v, dict):
                history_part = v
                v = v.get("results")
            if isinstance(v, list):
                candidates.append(v)
        if candidates:
            records = [r for c in candidates for r in c]
    # A device list with no history key at all is not an empty history: nothing was read.
    history_present = records is not None
    # An optional device list beside the history says how many OS devices could have records.
    in_scope = 0
    if isinstance(data, dict) and isinstance(data.get("devices"), list):
        in_scope = len([d for d in data["devices"] if isinstance(d, dict) and d.get("nodeClass") in OS_NODE_CLASSES])
    records = records if records is not None else []
    # An error or refusal envelope is never evidence, even when a device list rides along beside it,
    # and an error status on an outer wrapper counts as much as one on the unwrapped body.
    errored = is_error_body(data) or wrapper_errored(input) or is_error_body(history_part)
    readable = not errored and history_present and (any(isinstance(r, dict) and "status" in r for r in records) or (len(records) == 0 and in_scope > 0))

    failed_device_ids = set()
    failed_record_count = 0
    aged_out_count = 0
    total_records = len(records)
    status_counts = {}
    now = datetime.now(timezone.utc).timestamp()
    ceiling = now + 86400  # a stamp past now + a day is a fault (or epoch milliseconds), never a real time

    def usable_id(v):
        return isinstance(v, str) and v.strip() != "" or isinstance(v, int) and not isinstance(v, bool)

    def num(v):
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else None

    def dev(v):
        return str(v).strip()

    def text(v):
        return dev(v) if usable_id(v) else None

    def same_patch(f, i):
        # shortcut: no stable per-patch id in the API; kbNumber when both carry one, else name.
        fk, ik = text(f.get("kbNumber")), text(i.get("kbNumber"))
        if fk and ik:
            return fk == ik
        fn = text(f.get("name"))
        return fn is not None and fn == text(i.get("name"))

    # INSTALLED stamps per device. Only the same patch, installed at or after the failure, clears it: a cumulative update
    # that keeps failing must not read clean because some other patch (a daily definition update) installed.
    installs = {}
    for rec in records:
        if isinstance(rec, dict) and rec.get("status") == "INSTALLED" and usable_id(rec.get("deviceId")):
            t = num(rec.get("installedAt")) or num(rec.get("timestamp"))
            if t is None or t > ceiling:
                continue
            installs.setdefault(dev(rec["deviceId"]), []).append((t, rec))

    for rec in records:
        if not isinstance(rec, dict):
            continue
        status = rec.get("status") or "UNKNOWN"
        status_counts[status] = status_counts.get(status, 0) + 1
        if status == "FAILED":
            device_id = rec.get("deviceId")
            if not usable_id(device_id):
                continue
            t = num(rec.get("timestamp")) or num(rec.get("installedAt"))
            if t is not None and any(it >= t and same_patch(rec, ir) for it, ir in installs.get(dev(device_id), [])):
                continue
            if t is not None and t < now - FAILURE_WINDOW_DAYS * 86400:
                aged_out_count = aged_out_count + 1
                continue
            failed_record_count = failed_record_count + 1
            failed_device_ids.add(dev(device_id))

    scan_failure_count = len(failed_device_ids)

    transformation_errors = []
    api_errors = None
    if not readable:
        scan_failure_count = None
        api_errors = ["No readable OS patch install history was returned (empty, error or unrecognised body), "
                      "so scan failures could not be evaluated."]

    pass_reasons = []
    fail_reasons = []
    recommendations = []

    if scan_failure_count is None:
        fail_reasons.append(api_errors[0])
    elif scan_failure_count == 0:
        pass_reasons.append(
            f"No device has an unresolved FAILED OS patch install across {total_records} patch install records (status distribution: {status_counts})."
        )
    else:
        fail_reasons.append(
            f"{scan_failure_count} distinct device(s) have an unresolved FAILED OS patch install ({failed_record_count} failed patch records) out of {total_records} total patch records (status distribution: {status_counts})."
        )
        recommendations.append(
            "Investigate devices with FAILED patch status and re-trigger the OS patch scan/install cycle for those devices."
        )

    result = {
        "scanFailureCount": scan_failure_count,
        "totalPatchRecords": total_records,
        "failedPatchRecords": failed_record_count,
        "failedPatchRecordsAgedOut": aged_out_count,
    }

    return create_response(
        result=result,
        validation=validation,
        pass_reasons=pass_reasons,
        fail_reasons=fail_reasons,
        recommendations=recommendations,
        input_summary={
            "totalPatchRecords": total_records,
            "failedPatchRecords": failed_record_count,
            "distinctFailedDevices": scan_failure_count,
            "statusCounts": status_counts,
        },
        transformation_errors=transformation_errors,
        api_errors=api_errors,
        metadata={
            "transformationId": "scanFailureCount",
            "vendor": "NinjaOne",
            "category": "epp",
        },
    )
