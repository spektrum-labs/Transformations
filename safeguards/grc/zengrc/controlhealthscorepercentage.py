"""Transformation: controlHealthScorePercentage - ZenGRC, GET /api/v2/control-health/summary.

The tenant's average control health score (0-100, ZenGRC's own scale; letter grade A-F alongside) across the controls
in scope. A tenant with no controls, or with controls that have not yet been scored (average_score null, grade "I"),
is not measured (None): nothing has been assessed, so no percentage exists. An error body or a score outside 0-100
is not measured.
"""
import json
from datetime import datetime


def extract_validation(input_data):
    if isinstance(input_data, dict) and "validation" in input_data and isinstance(input_data["validation"], dict):
        return input_data["validation"]
    return {"status": "unknown", "errors": [], "warnings": ["Legacy input format - no schema validation performed"]}


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    """Standardized 5-section transformation response."""
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    response_metadata = {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "2.0"}
    if metadata:
        response_metadata.update(metadata)
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if api_err_list else "success", "errors": api_err_list},
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", []),
            },
            "transformation": {
                "status": "error" if transform_err_list else "success",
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


WRAPPERS = ["result", "response", "apiResponse", "api_response", "Output", "_response_data", "items", "results"]
VENDOR = "ZenGRC"
CATEGORY = "grc"


def error_in(cur):
    """A short error string when a vendor/IS error body is in hand, else None."""
    if cur.get("errors") or cur.get("error") is True or isinstance(cur.get("error"), (str, dict)):
        detail = cur.get("errors") or cur.get("error") or cur.get("message") or "error"
        return json.dumps(detail)[:300]
    code = cur.get("status_code") or cur.get("statusCode")
    if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
        return "HTTP " + str(code) + ": " + json.dumps(cur.get("message") or cur.get("detail") or "")[:200]
    return None


def raw_body(input):
    # A {data, validation} envelope means Token-Service passed the undrilled response.
    if isinstance(input, dict) and "validation" in input:
        return input.get("data")
    return input


def not_measured(key, problem, validation):
    return create_response(
        result={key: None},
        validation=validation,
        fail_reasons=[problem],
        api_errors=[problem],
        metadata={"transformationId": key, "vendor": VENDOR, "category": CATEGORY},
    )


def read_object(input, is_object, noun):
    """(obj, None) for a ZenGRC object satisfying `is_object` found at the body or under a wrapper, else (None, problem)."""
    cur = raw_body(input)
    for depth in range(8):
        if isinstance(cur, str):
            try:
                cur = json.loads(cur)
            except Exception:
                return None, "ZenGRC returned text that is not JSON; nothing to evaluate."
        if not isinstance(cur, dict):
            return None, "No ZenGRC " + noun + " in the response; nothing to evaluate."
        problem = error_in(cur)
        if problem is not None:
            return None, "ZenGRC returned an error instead of the " + noun + ": " + problem
        if is_object(cur):
            return cur, None
        nxt = None
        for key in WRAPPERS + ["data", "summary"]:
            if key in cur and isinstance(cur.get(key), (dict, str)):
                nxt = cur.get(key)
                break
        if nxt is None:
            return None, "No ZenGRC " + noun + " in the response; nothing to evaluate."
        cur = nxt
    return None, "No ZenGRC " + noun + " in the response; nothing to evaluate."


def as_number(value):
    """A float for an int/float (bools excluded, NaN excluded); None otherwise."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    v = float(value)
    return None if v != v else v


def is_summary(obj):
    return "total_controls" in obj and "average_score" in obj


def transform(input):
    key = "controlHealthScorePercentage"
    validation = extract_validation(input)
    summary, problem = read_object(input, is_summary, "control health summary")
    if problem is not None:
        return not_measured(key, problem, validation)
    total = summary.get("total_controls")
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        return not_measured(key, "ZenGRC reported no readable control count, so control health cannot be measured.", validation)
    if total == 0:
        return not_measured(key, "ZenGRC has no controls in scope, so control health cannot be measured.", validation)
    score = as_number(summary.get("average_score"))
    if score is None:
        return not_measured(key, ("ZenGRC has " + str(total) + " controls but " + ("reported a non-numeric average health score (" + json.dumps(summary.get("average_score"))[:40] + ")" if summary.get("average_score") is not None else "no average health score yet (no control has a completed assessment)") + ", so control health cannot be measured."), validation)
    if score < 0 or score > 100:
        return not_measured(key, "ZenGRC reported an average control health score outside 0-100 (" + str(score) + "); not measured.", validation)
    pct = round(score, 1)
    grade = summary.get("letter_grade")
    improving = summary.get("improving_count")
    declining = summary.get("declining_count")
    text = ("Average control health score " + str(pct) + " (grade " + str(grade) + ") across " + str(total) + " controls; "
            + str(improving) + " improving, " + str(declining) + " declining.")
    return create_response(
        result={key: pct, "letterGrade": grade, "totalControls": total, "improvingCount": improving, "decliningCount": declining},
        validation=validation,
        pass_reasons=[text],
        input_summary={"totalControls": total, "averageScore": pct, "letterGrade": grade},
        metadata={"transformationId": key, "vendor": VENDOR, "category": CATEGORY},
    )
