"""Transformation: confirmedLicensePurchased - ZenGRC, GET /api/v2/people/self.

True when the ZenGRC tenant answers the saved key ID / key secret with the calling Person record (type "Person" with an
id). This is a proxy: a resolvable caller shows the credential is valid and the tenant is live; it is not entitlement
evidence. An error body, a body that is not a Person, or an empty answer is not measured (None).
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
        for key in WRAPPERS + ["data"]:
            if key in cur and isinstance(cur.get(key), (dict, str)):
                nxt = cur.get(key)
                break
        if nxt is None:
            return None, "No ZenGRC " + noun + " in the response; nothing to evaluate."
        cur = nxt
    return None, "No ZenGRC " + noun + " in the response; nothing to evaluate."


def is_person(obj):
    return obj.get("type") == "Person" and isinstance(obj.get("id"), int) and not isinstance(obj.get("id"), bool) and obj.get("id") > 0


def transform(input):
    key = "confirmedLicensePurchased"
    validation = extract_validation(input)
    person, problem = read_object(input, is_person, "caller record")
    if problem is not None:
        return not_measured(key, problem, validation)
    text = "ZenGRC resolved the saved API key to Person " + str(person.get("id")) + " (" + str(person.get("zenace_context") or "zengrc") + " context)."
    return create_response(
        result={key: True, "personId": person.get("id")},
        validation=validation,
        pass_reasons=[text],
        input_summary={"personId": person.get("id")},
        metadata={"transformationId": key, "vendor": VENDOR, "category": CATEGORY},
    )
