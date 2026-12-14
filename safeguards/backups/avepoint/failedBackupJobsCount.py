import json
from datetime import datetime


def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for i in range(3):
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
        jobs = data
    elif isinstance(data, dict):
        jobs = data.get("data") or data.get("jobs") or []
        if not isinstance(jobs, list):
            jobs = []
    else:
        jobs = []

    api_errors = []
    if isinstance(data, dict):
        status_code = data.get("statusCode")
        if status_code is not None and status_code != 200:
            api_errors.append(f"Vendor returned statusCode={status_code}")

    total_jobs = len(jobs)
    failed_jobs = 0
    failed_job_ids = []

    for job in jobs:
        if not isinstance(job, dict):
            continue
        state = job.get("state") or ""
        backup_details = job.get("backupDetails") or {}
        if not isinstance(backup_details, dict):
            backup_details = {}
        failed_number = backup_details.get("failedNumber") or 0
        try:
            failed_number = int(failed_number)
        except (ValueError, TypeError):
            failed_number = 0

        is_failed_state = state != "Finished" and state != ""
        is_failed = is_failed_state or failed_number > 0

        if is_failed:
            failed_jobs = failed_jobs + 1
            job_id = job.get("id") or job.get("jobId") or "unknown"
            if len(failed_job_ids) < 10:
                failed_job_ids.append(job_id)

    pass_reasons = []
    fail_reasons = []
    recommendations = []

    if total_jobs == 0:
        fail_reasons.append("No backup job records were returned by listCloudBackupJobs; failed job count cannot be confirmed.")
        recommendations.append("Verify the backup job history endpoint is reachable and returning data for the lookback window.")
    elif failed_jobs > 0:
        sample = ", ".join([str(j) for j in failed_job_ids])
        fail_reasons.append(
            f"{failed_jobs} of {total_jobs} backup jobs reported a non-Finished state or backupDetails.failedNumber > 0 (e.g. job ids: {sample})."
        )
        recommendations.append("Investigate the failed backup jobs listed (state=FinishedException or failedNumber>0) and remediate the underlying connector/permission errors.")
    else:
        pass_reasons.append(
            f"All {total_jobs} backup jobs in the lookback window reported state='Finished' with backupDetails.failedNumber=0."
        )

    result = {
        "failedBackupJobsCount": failed_jobs,
        "totalJobsEvaluated": total_jobs,
    }

    input_summary = {
        "totalJobsEvaluated": total_jobs,
        "failedBackupJobsCount": failed_jobs,
    }

    return create_response(
        result=result,
        validation=validation,
        pass_reasons=pass_reasons,
        fail_reasons=fail_reasons,
        recommendations=recommendations,
        input_summary=input_summary,
        metadata={
            "transformationId": "failedBackupJobsCount",
            "vendor": "AvePoint",
            "category": "backup",
        },
        api_errors=api_errors,
    )
