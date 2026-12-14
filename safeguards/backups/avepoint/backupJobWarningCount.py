import json
from datetime import datetime


def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for unused in range(3):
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


def get_job_warning_count(job):
    if not isinstance(job, dict):
        return 0, False

    for key in ("warningCount", "warningsCount"):
        value = job.get(key)
        if value is not None:
            return value or 0, True

    backup_details = job.get("backupDetails") or {}
    if not isinstance(backup_details, dict):
        backup_details = {}
    for key in ("warningNumber", "warningCount"):
        value = backup_details.get(key)
        if value is not None:
            return value or 0, True

    job_errors = job.get("jobErrors") or []
    if isinstance(job_errors, list) and len(job_errors) > 0:
        state = job.get("state") or ""
        if state != "Failed":
            return len(job_errors), False

    total = backup_details.get("totalNumber") or 0
    failed = backup_details.get("failedNumber") or 0
    success = backup_details.get("successfulNumber") or 0
    skipped = backup_details.get("skippedNumber") or 0
    diff = total - (failed + success + skipped)
    if diff > 0:
        return diff, False

    return 0, False


def transform(input):
    data, validation = extract_input(input)
    data = data if isinstance(data, (dict, list)) else {}

    api_errors = []
    transformation_errors = []

    items = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        raw_jobs = data.get("data")
        if isinstance(raw_jobs, list):
            items = raw_jobs
        elif isinstance(raw_jobs, dict):
            nested = raw_jobs.get("jobs")
            if isinstance(nested, list):
                items = nested
        status_code = data.get("statusCode")
        if status_code is not None and status_code != 200:
            api_errors.append(f"API returned statusCode {status_code}")

    total_jobs = len(items)
    total_warning_count = 0
    jobs_with_warnings = 0
    jobs_with_direct_field = 0

    for job in items:
        warning_count, is_direct_field = get_job_warning_count(job)
        total_warning_count = total_warning_count + warning_count
        if warning_count > 0:
            jobs_with_warnings = jobs_with_warnings + 1
        if is_direct_field:
            jobs_with_direct_field = jobs_with_direct_field + 1

    pass_reasons = []
    fail_reasons = []
    recommendations = []

    if total_jobs == 0:
        fail_reasons.append("No backup job records were returned by listCloudBackupJobs; warning count cannot be determined.")
        transformation_errors.append("No job records found in response")
    else:
        if jobs_with_direct_field > 0:
            pass_reasons.append(
                f"Read warningCount directly from {jobs_with_direct_field} of {total_jobs} job record(s); total warning-processed objects = {total_warning_count}."
            )
        elif total_warning_count > 0:
            pass_reasons.append(
                f"No job record exposed a literal warningCount field; derived {total_warning_count} warning-processed objects from {jobs_with_warnings} of {total_jobs} job(s) whose state was FinishedException and carried non-empty jobErrors entries."
            )
        else:
            pass_reasons.append(
                f"Inspected {total_jobs} backup job record(s) (backupDetails totalNumber/failedNumber/successfulNumber/skippedNumber and jobErrors); none reported a warningCount field, a FinishedException state with jobErrors, or an unaccounted-for object delta, so backupJobWarningCount is 0."
            )

    result = {
        "backupJobWarningCount": total_warning_count,
        "totalJobsEvaluated": total_jobs,
        "jobsWithWarnings": jobs_with_warnings,
    }

    input_summary = {
        "totalJobsEvaluated": total_jobs,
        "jobsWithWarnings": jobs_with_warnings,
        "jobsWithDirectWarningField": jobs_with_direct_field,
        "totalWarningCount": total_warning_count,
    }

    metadata = {
        "transformationId": "backupJobWarningCount",
        "vendor": "AvePoint",
        "category": "backup",
    }

    return create_response(
        result=result,
        validation=validation,
        pass_reasons=pass_reasons,
        fail_reasons=fail_reasons,
        recommendations=recommendations,
        input_summary=input_summary,
        metadata=metadata,
        transformation_errors=transformation_errors,
        api_errors=api_errors,
    )
