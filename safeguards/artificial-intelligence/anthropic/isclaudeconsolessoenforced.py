"""
Transformation: isClaudeConsoleSSOEnforced
Vendor: Anthropic  |  Category: Artificial Intelligence
Product: Claude Console
Evaluates: Ensures single sign-on is enabled and enforced for Claude Console, so Console sign-in is not possible without the identity provider.
API Source: getEffectiveOrganizationSettings
Fail-closed: True only from an sso_enabled row and the surface flag both read as true; a refused call, an unreadable body, or a missing sso_enabled or surface row is None (Not evaluated), never False.
"""
import json
from datetime import datetime


def extract_input(input_data):
    """Extract data and validation from input, handling enriched + legacy formats."""
    # Decode a JSON string or bytes BEFORE inspecting shape. Without this a str body
    # matches no branch here, stays a str, and every caller's `isinstance(data, dict)`
    # test fails -- so a perfectly good response is read as "nothing came back" and the
    # criterion is answered from an empty shape. CLAUDE.md's `_parse_input` pattern makes
    # str, bytes and dict equivalent everywhere else in this repo; this family did not.
    # A string that is not JSON raises into each transform's existing handler: fail closed.
    if isinstance(input_data, (str, bytes)):
        if isinstance(input_data, bytes):
            input_data = input_data.decode("utf-8")
        input_data = json.loads(input_data)
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for attempt in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), dict):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped:
                break
    validation = {
        "status": "unknown",
        "errors": [],
        "warnings": ["Legacy input format - no schema validation performed"],
    }
    return data, validation


#: The criterion key Token-Service extracts from this file's transformedResponse. Every
#: result dict below is built with this same name, so the name that carries the answer and
#: the name create_response reads to decide whether there WAS an answer cannot drift apart.
#: That is the whole difference from a separate list of key names, which can be -- and has
#: been -- left behind when a file gains a key.
CRITERION = "isClaudeConsoleSSOEnforced"


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    """Create the standardized 5-section transformation response."""
    # Value-keyed, never name-keyed. A criterion reported as None was not measured, and
    # Token-Service grades an unmeasured criterion as FAILED unless dataCollection.status is
    # "error" -- which only a non-empty api_errors produces. Deriving that from the criterion's
    # own value covers the branches nobody thought about, transform()'s except included,
    # because the branch never has to remember to say so.
    if not api_errors and isinstance(result, dict) and result.get(CRITERION) is None:
        api_errors = (list(fail_reasons or []) or list(transformation_errors or [])
                      or ["The response could not answer this check, so it was not evaluated."])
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


METADATA = {
    "transformationId": "isClaudeConsoleSSOEnforced",
    "vendor": "Anthropic",
    "category": "Artificial Intelligence",
}


# Unique sentinel. object() is unavailable in the RestrictedPython sandbox
# Token-Service runs transforms in, so a fresh list is used instead: a list
# literal is never interned, which keeps the "is MISSING" identity checks valid.
MISSING = ["__missing__"]

TRUE_WORDS = ("true", "enabled", "on")
FALSE_WORDS = ("false", "disabled", "off")

# HTTP status -> why the call was refused. These are NOT posture findings: they mean
# the credential or tenancy cannot reach the endpoint, so the control is UNKNOWN
# rather than absent. Anthropic's compliance org-data endpoints (settings, groups,
# organizations, users) accept only a Compliance Access Key (sk-ant-api01-...)
# created in claude.ai; an Admin API key (sk-ant-admin01-...) gets 403, and a
# standalone Claude Console organization can reach the Activity Feed only.
REFUSAL_REASONS = {
    401: ("the credential was rejected",
          "Confirm the key is an admin-class key and has not been revoked or expired."),
    403: ("this organization's credential is not permitted to call the endpoint",
          "This endpoint requires a Compliance Access Key (sk-ant-api01-...) created in "
          "claude.ai > Organization settings > API with the read:org_audit scope. An Admin "
          "API key (sk-ant-admin01-...) from Claude Console returns 403 here. A standalone "
          "Claude Console organization cannot read these settings at all - treat this "
          "criterion as not applicable for that tenant rather than failed."),
    404: ("the endpoint or organization was not found",
          "Check the Organization ID. The compliance endpoints take a compliance "
          "organization uuid from GET /v1/compliance/organizations, which is a different "
          "value from the Console organization id shown at "
          "platform.claude.com/settings/organization."),
    429: ("the vendor rate-limited the call",
          "Compliance endpoints allow 600 requests/minute per parent organization. Retry."),
}


# Anthropic's documented error body carries no HTTP status of its own: it is
# {"error": {"type": ..., "message": ...}} and the status is on the response. The vendor's
# guidance is "Match on the HTTP status code and error.type, not on the message string"
# (compliance-errors.md), so the type is mapped back to the status REFUSAL_REASONS is keyed
# on. Without this the tailored 403 paragraph -- the one that tells an administrator to swap
# their key class -- never fires on the shape Anthropic actually sends.
ERROR_TYPE_STATUS = {
    "authentication_error": 401,
    "permission_error": 403,
    "not_found_error": 404,
    "rate_limit_error": 429,
}


def detect_refusal(data):
    """Return (status, why, fix) when the payload is an error envelope, else None.

    Three shapes reach a transform: Anthropic's own ({"error": {"type", "message"}}), the
    generic one (error / errorType / status == "Error" alongside statusCode), and
    Integration-Service's vendor relay ({"errorMessage", "vendorStatus": 403, ...}), which is
    what /integration/run returns when the vendor refuses.
    """
    if not isinstance(data, dict):
        return None
    err = data.get("error")
    relay_status = data.get("vendorStatus")
    is_relay = "errorMessage" in data or relay_status is not None
    is_generic = bool(err or data.get("errorType") or data.get("status") == "Error")
    if not (is_relay or is_generic):
        return None
    status = relay_status if relay_status is not None else (data.get("statusCode") or data.get("status_code"))
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = None
    if status is None and isinstance(err, dict):
        status = ERROR_TYPE_STATUS.get(err.get("type"))
    why, fix = REFUSAL_REASONS.get(status, (
        "the vendor call did not succeed",
        "Inspect the integration method response for the underlying error."))
    detail = data.get("errorMessage") or data.get("message") or ""
    if not detail and isinstance(err, dict):
        detail = err.get("message") or ""
    if detail:
        why = why + " (" + str(detail) + ")"
    return status, why, fix


def strict_bool(value):
    """True / False for an unambiguous boolean, else None.

    The old reader used bool(value), so a null value or an unrecognised string read
    as False, which is the compliant answer for this criterion.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        word = value.strip().lower()
        if word in TRUE_WORDS:
            return True
        if word in FALSE_WORDS:
            return False
    return None


def settings_map(data):
    """Reduce the effective-settings rows to {name: value}.

    A setting this organization's administrators cannot change is omitted from
    the response entirely, so a missing name means "not controllable here",
    never "off". Callers must distinguish absent from False, which is why this
    returns a plain dict and callers use the MISSING sentinel.
    """
    rows = None
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        for key in ("data", "settings"):
            if isinstance(data.get(key), list):
                rows = data[key]
                break
    if rows is None:
        rows = []
    out = {}
    for row in rows:
        if isinstance(row, dict) and row.get("name") is not None:
            name = row["name"]
            value = row.get("value", MISSING)
            # Two rows disagreeing about one setting prove nothing either way.
            if name in out and out[name] != value:
                value = MISSING
            out[name] = value
    return out


def evaluate(input):
    data, validation = extract_input(input)
    # Token-Service navigates into the response's "data" key (codeexecutor
    # navigation_keys), so this transform usually receives the bare navigated
    # value. Accept that, the returnSpec-mapped dict, and the raw API body so
    # the same file works in the live pipeline and in direct/local testing.
    refusal = detect_refusal(data)
    if refusal:
        refusal_status, refusal_why, refusal_fix = refusal
        return create_response(
            result={CRITERION: None, "endpointReachable": False, "httpStatus": refusal_status},
            validation=validation,
            fail_reasons=[
                "The organization settings could not be read because " + refusal_why +
                ". This is a connectivity or credential-scope result, not a finding about "
                "the organization's configuration - the control's real state is unknown."
            ],
            recommendations=[refusal_fix],
            input_summary={"endpointReachable": False, "httpStatus": refusal_status},
            metadata=METADATA,
        )

    settings = settings_map(data)
    settings_count = len(settings)
    sso_enabled = settings.get("sso_enabled", MISSING)

    if sso_enabled is MISSING:
        return create_response(
            result={CRITERION: None, "ssoEnabled": None, "consoleEnforced": None},
            validation=validation,
            fail_reasons=[
                "The effective organization settings response did not include an 'sso_enabled' "
                "row, so Claude Console single sign-on enforcement cannot be proven."
            ],
            recommendations=["Confirm the organization's plan supports SSO, then configure and enforce it."],
            input_summary={"settingsReported": settings_count, "settingPresent": False},
            metadata=METADATA,
        )

    sso = strict_bool(sso_enabled)
    if sso is None:
        return create_response(
            result={CRITERION: None, "ssoEnabled": None, "consoleEnforced": None},
            validation=validation,
            fail_reasons=["The 'sso_enabled' setting's value is not a recognisable boolean, so Claude Console SSO enforcement cannot be proven."],
            recommendations=["Re-run the check; if it persists, report the raw effective organization settings response to the Spektrum integrations team."],
            input_summary={"settingsReported": settings_count, "settingPresent": True},
            metadata=METADATA,
        )

    if not sso:
        return create_response(
            result={CRITERION: False, "ssoEnabled": False, "consoleEnforced": None},
            validation=validation,
            fail_reasons=["SSO is not enabled for this organization (sso_enabled is false)."],
            recommendations=["Enable single sign-on for the organization, then turn on enforcement for Claude Console."],
            input_summary={"settingsReported": settings_count, "ssoEnabled": False},
            metadata=METADATA,
        )

    flag = settings.get("sso_console_enforced", MISSING)
    if flag is MISSING:
        return create_response(
            result={CRITERION: None, "ssoEnabled": True, "consoleEnforced": None},
            validation=validation,
            fail_reasons=[
                "Single sign-on is enabled but the effective organization settings response did not "
                "include a 'sso_console_enforced' row, so enforcement on Claude Console cannot be proven. An absent "
                "setting is not an 'off' setting."
            ],
            recommendations=["Turn on \"Require SSO for Console\" in Console settings > Identity and access. If the option is not shown, Anthropic must enable Console SSO for the organization (via the account team), or the Console and claude.ai organizations must be merged."],
            input_summary={"settingsReported": settings_count, "ssoEnabled": True, "flagReported": False},
            metadata=METADATA,
        )

    enforced = strict_bool(flag)
    if enforced is None:
        return create_response(
            result={CRITERION: None, "ssoEnabled": True, "consoleEnforced": None},
            validation=validation,
            fail_reasons=["The 'sso_console_enforced' setting's value is not a recognisable boolean, so Claude Console SSO enforcement cannot be proven."],
            recommendations=["Re-run the check; if it persists, report the raw effective organization settings response to the Spektrum integrations team."],
            input_summary={"settingsReported": settings_count, "settingPresent": True},
            metadata=METADATA,
        )

    if enforced:
        pass_reasons = ["SSO is enabled and enforced for Claude Console."]
        fail_reasons = []
        recommendations = []
    else:
        pass_reasons = []
        fail_reasons = ["SSO is enabled but not enforced for Claude Console (sso_console_enforced is false), so Console sign-in is possible without SSO."]
        recommendations = ["Turn on \"Require SSO for Console\" in Console settings > Identity and access. If the option is not shown, Anthropic must enable Console SSO for the organization (via the account team), or the Console and claude.ai organizations must be merged."]

    return create_response(
        result={CRITERION: enforced, "ssoEnabled": True, "consoleEnforced": enforced},
        validation=validation,
        pass_reasons=pass_reasons,
        fail_reasons=fail_reasons,
        recommendations=recommendations,
        input_summary={"settingsReported": settings_count, "flagReported": True},
        metadata=METADATA,
    )


def transform(input):
    try:
        return evaluate(input)
    except Exception as exc:  # never raise into the pipeline
        return create_response(
            result={CRITERION: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(exc)],
            fail_reasons=["Transformation raised an unexpected error: " + str(exc)],
            recommendations=["Report this to the Spektrum integrations team with the raw API response."],
            metadata=METADATA,
        )
