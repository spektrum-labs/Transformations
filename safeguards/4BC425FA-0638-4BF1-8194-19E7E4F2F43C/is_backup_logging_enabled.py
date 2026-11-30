"""
Transformation: isBackupLoggingEnabled
Vendor: AWS
Category: Backups / Compliance

Backup activity is logged when a CloudTrail trail that covers the region is logging AND records management
events (AWS Backup, RDS snapshot and restore calls are management events). Reads the workflow's `trails`
(DescribeTrails, includeShadowTrails), `trailStatus` (GetTrailStatus) and `trailEventSelectors`
(GetEventSelectors), the last two for each trail in `trails.trailList`, in the same order.

DescribeTrails called in a region lists only trails that cover that region (a multi-region trail homed
elsewhere appears as its shadow trail), so every listed trail qualifies; a trail with neither a Name nor a
TrailARN is not recognised and counts as unknown (its place is kept, because statuses and selectors are matched
by position).

A trail is judged yes, no or unknown:
  * yes: IsLogging is true and its selectors record management events: a classic event selector with
    IncludeManagementEvents true and ReadWriteType All or WriteOnly, or an advanced event selector with
    eventCategory Management that does not restrict readOnly to true and has no other field selector (an
    eventSource, eventName or resource filter may leave out the backup calls, so such a selector is unknown).
  * no: IsLogging is false, or it is logging but its selectors were read and record no management events.
  * unknown: the status, or (for a logging trail) the selectors, were not read.
Verdict:
  * True: some trail is yes.
  * False: the trails read succeeded and lists no trail, or every trail is no.
  * None (not evaluated): `trails` absent, a stepError marker (a denied or failed read; judged first), an AWS
    error body or an unrecognised shape; or no trail is yes and some trail is unknown (a status list or selector
    list cut short by the step's item cap leaves the later trails unknown).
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


def records_management(selector):
    """True/False whether a GetEventSelectors answer records management events, None when unreadable."""
    if not isinstance(selector, dict) or step_error(selector) is not None:
        return None
    classic = selector.get("EventSelectors")
    advanced = selector.get("AdvancedEventSelectors")
    if not isinstance(classic, list) and not isinstance(advanced, list):
        return None
    for sel in classic if isinstance(classic, list) else []:
        if isinstance(sel, dict) and sel.get("IncludeManagementEvents") is True \
                and sel.get("ReadWriteType") in ("All", "WriteOnly"):
            return True
    unsure = False
    for sel in advanced if isinstance(advanced, list) else []:
        fields = sel.get("FieldSelectors") if isinstance(sel, dict) else None
        if not isinstance(fields, list):
            continue
        category = False
        read_only_only = False
        other = False
        for f in fields:
            if not isinstance(f, dict):
                other = True
            elif f.get("Field") == "eventCategory":
                category = "Management" in (f.get("Equals") or [])
            elif f.get("Field") == "readOnly":
                read_only_only = (f.get("Equals") or []) == ["true"]
            else:
                other = True  # eventSource, eventName, resources...: may leave out the backup calls
        if category and not read_only_only:
            if not other:
                return True
            unsure = True
    return None if unsure else False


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
        # An unrecognised entry keeps its place (statuses and selectors are matched by position) and is unknown.
        summary = {"trails": len(trail_list)}
        if not trail_list:
            return create_response(
                result={criteriaKey: False}, validation=validation, input_summary=summary,
                fail_reasons=["No CloudTrail trail covers the region, so backup activity is not logged"],
                recommendations=["Create a multi-region CloudTrail trail and turn logging on"])

        statuses = data.get("trailStatus")
        selectors = data.get("trailEventSelectors")
        statuses = statuses if isinstance(statuses, list) and step_error(statuses) is None else []
        selectors = selectors if isinstance(selectors, list) and step_error(selectors) is None else []
        yes = no = unknown = 0
        for i in range(len(trail_list)):
            trail = trail_list[i]
            status = statuses[i] if i < len(statuses) else None
            if not isinstance(trail, dict) or not (trail.get("Name") or trail.get("TrailARN")):
                unknown += 1
            elif not isinstance(status, dict) or not isinstance(status.get("IsLogging"), bool):
                unknown += 1
            elif status["IsLogging"] is False:
                no += 1
            else:
                records = records_management(selectors[i] if i < len(selectors) else None)
                if records is True:
                    yes += 1
                elif records is False:
                    no += 1
                else:
                    unknown += 1
        summary.update({"trailsLoggingManagementEvents": yes, "trailsNotLogging": no, "trailsUnjudged": unknown})
        if yes:
            return create_response(
                result={criteriaKey: True}, validation=validation, input_summary=summary,
                pass_reasons=["At least one CloudTrail trail covering the region is logging management events"])
        if unknown:
            return not_measured(validation, "%d trail(s) could not be judged (status or event selectors not read) and "
                                            "none of the others is logging management events, so logging was not "
                                            "measured" % unknown, summary)
        return create_response(
            result={criteriaKey: False}, validation=validation, input_summary=summary,
            fail_reasons=["No CloudTrail trail covering the region is logging management events (%d checked)" % no],
            recommendations=["Start logging on a multi-region CloudTrail trail that records management events"])

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            fail_reasons=[f"Transformation error: {str(e)}"]
        )
