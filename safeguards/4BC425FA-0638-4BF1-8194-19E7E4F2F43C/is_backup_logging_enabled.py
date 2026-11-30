"""
Transformation: isBackupLoggingEnabled
Vendor: AWS
Category: Backups / Compliance

Backup activity is logged when at least one CloudTrail trail that covers the region is logging. Reads the
workflow's `trails` (CloudTrail DescribeTrails, includeShadowTrails) and `trailStatus` (GetTrailStatus for
each trail in `trails.trailList`, in the same order).

DescribeTrails called in a region lists only trails that cover that region (a multi-region trail homed
elsewhere appears as its shadow trail), so every listed trail qualifies; a trail with neither a Name nor a
TrailARN is not recognised and is ignored.
  * True: a qualifying trail's status shows IsLogging true.
  * False: the trails read succeeded and lists no trail, or every qualifying trail's status was read and none
    is logging, and no trail went unjudged (a status list cut short by the step's item cap is not a False).
  * None (not evaluated): `trails` absent, a stepError marker (a denied or failed read; judged first), an AWS
    error body or an unrecognised shape; or trails exist but no status could be read (absent, a stepError, or
    per-trail error records).
Names, ARNs and buckets are never copied into the result.
"""

import json
from datetime import datetime

#: The criterion this file answers; a None value is reported as not measured.
CRITERIA_KEY = "isBackupLoggingEnabled"


def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for _ in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), dict):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped:
                break
    return data, {"status": "unknown", "errors": [], "warnings": ["Legacy input format"]}


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, transformation_errors=None, api_errors=None, additional_findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    # Not measured is read off the criterion's value, so every path that leaves it None -- the
    # except branch included -- reaches Token-Service as not evaluated rather than as a gap.
    measured = result.get(CRITERIA_KEY) is not None
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {
                "status": "success" if measured else "error",
                "errors": [] if measured else (api_errors or fail_reasons or transformation_errors
                                               or ["The response could not answer this check, so it was not evaluated."])
            },
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", [])
            },
            "transformation": {
                "status": "error" if (transformation_errors or []) else "success",
                "errors": transformation_errors or [],
                "inputSummary": input_summary or {}
            },
            "evaluation": {
                "passReasons": pass_reasons or [],
                "failReasons": fail_reasons or [],
                "recommendations": recommendations or [],
                "additionalFindings": additional_findings or []
            },
            "metadata": {
                "evaluatedAt": datetime.utcnow().isoformat() + "Z",
                "schemaVersion": "1.0",
                "transformationId": "isBackupLoggingEnabled",
                "vendor": "AWS",
                "category": "Backups"
            }
        }
    }


def step_error(value):
    """The stepError marker of a continueOnError step (recorded under its output key), or None."""
    if isinstance(value, dict):
        if value.get("stepError"):
            return value
        inner = value.get("apiResponse")
        if isinstance(inner, dict) and inner.get("stepError"):
            return inner
    return None


def error_reason(value):
    """A fixed reason when the value is an AWS or Integration-Service error, else None."""
    if not isinstance(value, dict):
        return None
    if value.get("__type") or value.get("error") is True or isinstance(value.get("Error"), dict):
        return "AWS returned an error"
    code = value.get("statusCode", value.get("status_code"))
    if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
        return "HTTP " + str(code)
    return None


def not_measured(validation, reason, summary=None):
    return create_response(result={CRITERIA_KEY: None}, validation=validation, api_errors=[reason],
                           fail_reasons=["Not measured: " + reason], input_summary=summary or {},
                           recommendations=["Let the AWS credential call CloudTrail DescribeTrails and GetTrailStatus."])


def transform(input):
    criteriaKey = CRITERIA_KEY

    try:
        if isinstance(input, str):
            input = json.loads(input)
        elif isinstance(input, bytes):
            input = json.loads(input.decode("utf-8"))

        data, validation = extract_input(input)

        if validation.get("status") == "failed":
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                fail_reasons=["Input validation failed"]
            )

        trails = data.get("trails") if isinstance(data, dict) else None
        if trails is None:
            return not_measured(validation, "The response has no trails read (CloudTrail DescribeTrails), so logging "
                                            "was not measured")
        marker = step_error(trails)
        if marker is not None:
            code = marker.get("statusCode")
            return not_measured(validation, "The CloudTrail DescribeTrails read failed" +
                                (" (HTTP " + str(code) + ")" if isinstance(code, int) else "") +
                                ", so logging was not measured")
        bad = error_reason(trails)
        if bad:
            return not_measured(validation, "The CloudTrail DescribeTrails read returned an error (" + bad + ")")
        trail_list = trails.get("trailList") if isinstance(trails, dict) else None
        if not isinstance(trail_list, list):
            return not_measured(validation, "The trails read has no trailList, so its shape is not recognised")
        trail_list = [t for t in trail_list if isinstance(t, dict) and (t.get("Name") or t.get("TrailARN"))]
        summary = {"trails": len(trail_list)}
        if not trail_list:
            return create_response(
                result={criteriaKey: False}, validation=validation, input_summary=summary,
                fail_reasons=["No CloudTrail trail covers the region, so backup activity is not logged"],
                recommendations=["Create a multi-region CloudTrail trail and turn logging on"])

        statuses = data.get("trailStatus")
        if step_error(statuses) is not None or not isinstance(statuses, list):
            return not_measured(validation, "No CloudTrail trail status could be read (GetTrailStatus), so whether "
                                            "any trail is logging was not measured", summary)
        # Status i answers trail i; the step's item cap can leave later trails without one.
        read = [st for st in statuses if isinstance(st, dict) and isinstance(st.get("IsLogging"), bool)]
        summary["statusesRead"] = len(read)
        summary["statusesUnreadable"] = len(statuses) - len(read)
        summary["trailsWithoutStatus"] = max(len(trail_list) - len(statuses), 0)
        if any(st["IsLogging"] for st in read):
            return create_response(
                result={criteriaKey: True}, validation=validation, input_summary=summary,
                pass_reasons=["At least one CloudTrail trail covering the region is logging"])
        if not read:
            return not_measured(validation, "No CloudTrail trail status could be read (GetTrailStatus), so whether "
                                            "any trail is logging was not measured", summary)
        if summary["statusesUnreadable"] or summary["trailsWithoutStatus"]:
            return not_measured(validation, "%d trail(s) have no readable status and none of the others is logging, "
                                            "so logging was not measured"
                                % (summary["statusesUnreadable"] + summary["trailsWithoutStatus"]), summary)
        return create_response(
            result={criteriaKey: False}, validation=validation, input_summary=summary,
            fail_reasons=["No CloudTrail trail covering the region is logging (%d read)" % len(read)],
            recommendations=["Start logging on a multi-region CloudTrail trail"])

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            fail_reasons=[f"Transformation error: {str(e)}"]
        )
