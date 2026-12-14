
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

    total_processed = 0
    total_successful = 0
    total_failed = 0
    job_count = 0

    for job in jobs:
        if not isinstance(job, dict):
            continue
        job_count = job_count + 1
        details = job.get("backupDetails")
        if isinstance(details, dict):
            job_total = details.get("totalNumber")
            job_failed = details.get("failedNumber")
            job_successful = details.get("successfulNumber")
        else:
            job_total = job.get("totalCount")
            job_failed = job.get("failedCount")
            job_successful = job.get("successfulCount")
        job_total = job_total if isinstance(job_total, (int, float)) else 0
        job_failed = job_failed if isinstance(job_failed, (int, float)) else 0
        job_successful = job_successful if isinstance(job_successful, (int, float)) else 0
        total_processed = total_processed + job_total
        total_successful = total_successful + job_successful
        total_failed = total_failed + job_failed

    if total_processed > 0:
        success_rate = round((total_successful / total_processed) * 100.0, 2)
    else:
        success_rate = round((total_successful / 1), 2) * 0

    input_summary = {
        "jobCount": job_count,
        "totalProcessed": total_processed,
        "totalSuccessful": total_successful,
        "totalFailed": total_failed,
    }

    pass_reasons = []
    fail_reasons = []
    recommendations = []
    api_errors = []

    if job_count == 0:
        api_errors.append("No job records found in response")
        fail_reasons.append("No backup job records were returned by listCloudBackupJobs; success rate cannot be computed.")
        recommendations.append("Verify the backup job history endpoint is reachable and the tenant has recent backup jobs.")
    elif total_processed == 0:
        fail_reasons.append(
            f"{job_count} backup jobs were returned but all report 0 total processed objects (backupDetails.totalNumber=0); success rate is undefined."
        )
        recommendations.append("Investigate why backup jobs are processing zero objects.")
    elif success_rate >= 95.0:
        pass_reasons.append(
            f"Across {job_count} backup jobs totaling {total_processed} processed objects, {total_successful} succeeded and {total_failed} failed, yielding a {success_rate}% success rate."
        )
    else:
        fail_reasons.append(
            f"Across {job_count} backup jobs totaling {total_processed} processed objects, only {total_successful} succeeded and {total_failed} failed, yielding a {success_rate}% success rate, below the 95% target."
        )
        recommendations.append(
            f"Review failed backup job errors ({total_failed} failed objects across {job_count} jobs) in the AvePoint console and remediate recurring failure causes."
        )

    return create_response(
        result={
            "backupSuccessRatePercentage": success_rate,
            "totalJobs": job_count,
            "totalObjectsProcessed": total_processed,
            "totalObjectsSuccessful": total_successful,
            "totalObjectsFailed": total_failed,
        },
        validation=validation,
        pass_reasons=pass_reasons,
        fail_reasons=fail_reasons,
        recommendations=recommendations,
        input_summary=input_summary,
        api_errors=api_errors,
        metadata={"transformationId": "backupSuccessRatePercentage", "vendor": "AvePoint", "category": "backup"},
    )
