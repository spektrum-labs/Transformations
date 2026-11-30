"""scanFailureCount: devices with an OS patch install that FAILED in the last FAILURE_WINDOW_DAYS days and was
not followed by a later INSTALLED of the same patch on the same device. Reads the OS patch-install history
(/v2/queries/os-patch-installs), not the Pending/Failed/Rejected OS Patches report."""
import json
from datetime import datetime, timezone

FAILURE_WINDOW_DAYS = 30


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

    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = data.get("results") or data.get("data") or []
        if not isinstance(records, list):
            records = []
    else:
        records = []

    failed_device_ids = set()
    failed_record_count = 0
    total_records = len(records)
    status_counts = {}
    cutoff = datetime.now(timezone.utc).timestamp() - FAILURE_WINDOW_DAYS * 86400

    now = datetime.now(timezone.utc).timestamp()
    cutoff = now - FAILURE_WINDOW_DAYS * 86400
    ceiling = now + 86400  # a stamp past now + a day is a fault (or epoch milliseconds), never a real time

    def usable_id(v):
        return isinstance(v, str) and v.strip() != "" or isinstance(v, int) and not isinstance(v, bool)

    def num(v):
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else None

    def patch_ids(rec):
        # shortcut: patch identity is kbNumber and/or name (no stable per-patch id in the API); an
        # install matches a failure on either. Upgrade if the API adds one.
        return [v.strip() if isinstance(v, str) else v for v in (rec.get("kbNumber"), rec.get("name")) if usable_id(v)]

    # Latest INSTALLED stamp per (device, kb) and (device, name); a FAILED at or before it was resolved.
    installed_at = {}
    for rec in records:
        if isinstance(rec, dict) and rec.get("status") == "INSTALLED" and usable_id(rec.get("deviceId")):
            t = num(rec.get("installedAt")) or num(rec.get("timestamp"))
            if t is None or t > ceiling:
                continue
            for pid in patch_ids(rec):
                k = (rec["deviceId"], pid)
                installed_at[k] = max(t, installed_at.get(k, t))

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
            if t is not None and t < cutoff:
                continue
            # equal stamps: an INSTALLED at or after the FAILED resolves it
            if t is not None and any(installed_at.get((device_id, pid), -1) >= t for pid in patch_ids(rec)):
                continue
            failed_record_count = failed_record_count + 1
            failed_device_ids.add(device_id)

    scan_failure_count = len(failed_device_ids)

    transformation_errors = []
    if total_records == 0:
        transformation_errors.append("No OS patch records found in report")

    pass_reasons = []
    fail_reasons = []
    recommendations = []

    if scan_failure_count == 0:
        pass_reasons.append(
            f"No device has an unresolved FAILED OS patch install in the last {FAILURE_WINDOW_DAYS} days across {total_records} patch install records (status distribution: {status_counts})."
        )
    else:
        fail_reasons.append(
            f"{scan_failure_count} distinct device(s) have an unresolved FAILED OS patch install in the last {FAILURE_WINDOW_DAYS} days ({failed_record_count} failed patch records) out of {total_records} total patch records (status distribution: {status_counts})."
        )
        recommendations.append(
            "Investigate devices with FAILED patch status and re-trigger the OS patch scan/install cycle for those devices."
        )

    result = {
        "scanFailureCount": scan_failure_count,
        "totalPatchRecords": total_records,
        "failedPatchRecords": failed_record_count,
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
        metadata={
            "transformationId": "scanFailureCount",
            "vendor": "NinjaOne",
            "category": "epp",
        },
    )
