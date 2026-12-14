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


def transform(input):
    data, validation = extract_input(input)
    data = data if isinstance(data, (dict, list)) else {}

    if isinstance(data, list):
        jobs = data
    elif isinstance(data, dict):
        jobs = data.get("data") or []
        if not isinstance(jobs, list):
            jobs = []
    else:
        jobs = []

    total_skipped = 0
    jobs_with_skips = 0
    jobs_evaluated = 0
    api_errors = []

    for job in jobs:
        if not isinstance(job, dict):
            continue
        jobs_evaluated = jobs_evaluated + 1
        backup_details = job.get("backupDetails") or {}
        skipped = 0
        if isinstance(backup_details, dict):
            skipped_raw = backup_details.get("skippedNumber")
            if skipped_raw is None:
                skipped_raw = job.get("skippedCount")
            if isinstance(skipped_raw, (int, float)):
                skipped = int(skipped_raw)
        else:
            skipped_raw = job.get("skippedCount")
            if isinstance(skipped_raw, (int, float)):
                skipped = int(skipped_raw)
        total_skipped = total_skipped + skipped
        if skipped > 0:
            jobs_with_skips = jobs_with_skips + 1

    if jobs_evaluated == 0:
        return create_response(
            result={"backupJobSkippedObjectsCount": total_skipped},
            validation=validation,
            fail_reasons=["No backup job records were present in the API response to evaluate skipped object counts."],
            recommendations=["Verify the backup job history endpoint is returning data for this tenant."],
            input_summary={"jobsEvaluated": jobs_evaluated, "totalSkipped": total_skipped},
            api_errors=api_errors,
            metadata={"transformationId": "backupJobSkippedObjectsCount", "vendor": "AvePoint", "category": "backup"},
        )

    pass_reasons = []
    fail_reasons = []
    recommendations = []

    if total_skipped > 0:
        fail_reasons.append(
            f"{total_skipped} objects were skipped across {jobs_with_skips} of {jobs_evaluated} backup jobs in the evaluated window (backupDetails.skippedNumber summed per job)."
        )
        recommendations.append(
            "Review jobErrors on the affected jobs to determine why objects were skipped and remediate permission or connectivity issues."
        )
    else:
        pass_reasons.append(
            f"All {jobs_evaluated} backup jobs in the evaluated window report backupDetails.skippedNumber=0, so no objects were skipped."
        )

    return create_response(
        result={"backupJobSkippedObjectsCount": total_skipped},
        validation=validation,
        pass_reasons=pass_reasons,
        fail_reasons=fail_reasons,
        recommendations=recommendations,
        input_summary={"jobsEvaluated": jobs_evaluated, "jobsWithSkips": jobs_with_skips, "totalSkipped": total_skipped},
        api_errors=api_errors,
        metadata={"transformationId": "backupJobSkippedObjectsCount", "vendor": "AvePoint", "category": "backup"},
    )
