"""
Transformation: isUnifiedAuditLoggingEnabled (Exchange Online, Microsoft One-Click)
Vendor: Microsoft
Category: Security / Logging

Input: the certificate PowerShell Lambda response for scripts/GetAdminAuditLogConfig-Cert.ps1
(Integration-Service ms365-oneclick definition, method getAdminAuditLogConfig). The Lambda wraps
the script output as {"Success": ..., "Output": {...}, "Error": ...}; the script output is
    {"success": true, "unifiedAuditLogIngestionEnabled": <bool or null>, ...}
or, when the script fails, {"success": false, "PSError": "..."}.

unifiedAuditLogIngestionEnabled is Exchange Online Get-AdminAuditLogConfig
UnifiedAuditLogIngestionEnabled: the tenant setting itself, which Graph does not expose
(the Graph read in isunifiedauditloggingenabled.py can only ever say True or Not evaluated).

Verdict policy (ENG-1291, CSP-005):
  * True  -- only when success is true and unifiedAuditLogIngestionEnabled is the boolean true.
  * False -- only when success is true and unifiedAuditLogIngestionEnabled is the boolean false.
  * None  -- every other case, reported as Not evaluated with a reason naming the cause:
             a PSError, a Lambda or collector error body, success not true, a missing field,
             a string or any other non-boolean value, or an unreadable body.

Routing: a refusal that names a permission the customer grants also carries
additionalInfo.dataCollection.errorCode "scope_not_granted" and requiredScope (the EXO app-only
directory-role refusal, and Get-AdminAuditLogConfig not available to the app's Exchange role).
Every other Not evaluated carries no errorCode and stays Spektrum's to fix.
"""

import json
from datetime import datetime


CRITERIA_KEY = "isUnifiedAuditLoggingEnabled"
ALIAS_KEY = "isUnifiedAuditLogEnabled"
FIELD = "unifiedAuditLogIngestionEnabled"
EVIDENCE_HINT = ("Upload evidence instead, for example Exchange Online PowerShell "
                 "Get-AdminAuditLogConfig output showing UnifiedAuditLogIngestionEnabled = True.")
ENABLE_HINT = ("Turn on audit log recording in the Microsoft Purview portal (Audit, Start recording user "
               "and admin activity), or run Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true "
               "in Exchange Online PowerShell.")
ROLE_HINT = ("Check that the Spektrum application holds an Exchange Online role covering "
             "Get-AdminAuditLogConfig (View-Only Audit Logs or Audit Logs), then re-evaluate this check.")

# A permission the customer has not granted is not a Spektrum defect: the check carries
# errorCode "scope_not_granted" and the exact grant, the same machine contract as the sibling
# One-Click Exchange checks (isantiphishingenabled_oneclick.py), so the platform and CLI say
# "grant the role", not "fix the connection".
SCOPE_NOT_GRANTED = "scope_not_granted"
# Exchange Online refused the app-only sign-in because the app holds no supported directory role.
# Same text and same required scope as the sibling checks, so one grant clears all of them.
EXCHANGE_ACCESS_ERROR = "Could not connect to Microsoft 365: Exchange access is not complete"
REQUIRED_EXCHANGE_ROLE = "Global Reader (Microsoft Entra directory role) assigned to the Spektrum application"
EXCHANGE_ACCESS_HINT = "Complete Exchange access in Microsoft One-Click, then re-evaluate this check."
# Signed in, but the app's Exchange role does not include Get-AdminAuditLogConfig.
REQUIRED_AUDIT_ROLE = "View-Only Audit Logs (Exchange Online role) assigned to the Spektrum application"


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
                    recommendations=None, input_summary=None, transformation_errors=None, api_errors=None, additional_findings=None,
                    error_code=None, required_scope=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    data_collection = {
        "status": "error" if (api_errors or []) else "success",
        "errors": api_errors or []
    }
    if error_code:
        data_collection["errorCode"] = error_code
        if required_scope:
            data_collection["requiredScope"] = required_scope
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": data_collection,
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
                "transformationId": "isUnifiedAuditLoggingEnabled",
                "vendor": "Microsoft",
                "category": "Security"
            }
        }
    }


def verdict(value):
    return {CRITERIA_KEY: value, ALIAS_KEY: value}


def not_evaluated(reason, validation=None, input_summary=None, transformation_errors=None, hint=None,
                  error_code=None, required_scope=None, api_error=None):
    """Criterion None plus an api_errors entry: the evaluator records it as Not evaluated."""
    recommendations = [EVIDENCE_HINT]
    if hint:
        recommendations = [hint, EVIDENCE_HINT]
    return create_response(
        result=verdict(None),
        validation=validation,
        fail_reasons=[reason],
        recommendations=recommendations,
        input_summary=input_summary,
        transformation_errors=transformation_errors,
        api_errors=[api_error or reason],
        error_code=error_code,
        required_scope=required_scope
    )


def http_status(data):
    """The HTTP status an error body carries (Lambda/collector), or 0 when it carries none."""
    for key in ["vendorStatus", "statusCode", "status_code"]:
        value = data.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
    return 0


def is_exchange_access_required_error(text):
    """The EXO app-only role refusal returned before the Exchange connection completes."""
    return "failed to connect to exchange online" in text and "exo app-only authentication" in text


def ps_error_reason(raw_error):
    """Reason, next step and machine routing for a PowerShell error. The vendor text is never echoed.

    Returns (reason, hint, error_code, required_scope, api_error). A refusal that names a permission
    the customer grants carries error_code "scope_not_granted" and the exact grant; every other error
    stays a plain Not evaluated with no error_code, so it remains Spektrum's to fix.
    """
    text = str(raw_error or "").lower()
    if is_exchange_access_required_error(text):
        return ("Exchange access is required for this check: the Spektrum application holds no Microsoft "
                "Entra directory role that Exchange Online accepts, so Unified Audit Logging was not "
                "evaluated."), EXCHANGE_ACCESS_HINT, SCOPE_NOT_GRANTED, REQUIRED_EXCHANGE_ROLE, EXCHANGE_ACCESS_ERROR
    if "failed to connect to exchange online" in text:
        return ("Spektrum could not connect to Exchange Online for this tenant, so Unified Audit "
                "Logging was not evaluated."), EXCHANGE_ACCESS_HINT, None, None, None
    if "get-adminauditlogconfig" in text and ("not recognized" in text or "access" in text or "denied" in text):
        return ("Exchange Online did not let the Spektrum application run Get-AdminAuditLogConfig. "
                "Its Exchange role may not include audit log configuration, so Unified Audit Logging "
                "was not evaluated."), ROLE_HINT, SCOPE_NOT_GRANTED, REQUIRED_AUDIT_ROLE, None
    if "token request failed" in text:
        return ("Microsoft did not issue a sign-in token for the Exchange Online read, so Unified "
                "Audit Logging was not evaluated."), "Check the Microsoft One-Click connection, then re-evaluate this check.", None, None, None
    return ("Exchange Online returned an error when reading the audit log configuration, so Unified "
            "Audit Logging was not evaluated."), None, None, None, None


def transform(input):
    try:
        if isinstance(input, str):
            input = json.loads(input)
        elif isinstance(input, bytes):
            input = json.loads(input.decode("utf-8"))

        data, validation = extract_input(input)

        if validation.get("status") == "failed":
            return not_evaluated(
                "The Microsoft response could not be validated, so Unified Audit Logging was not evaluated.",
                validation=validation
            )

        if not isinstance(data, dict):
            return not_evaluated(
                "Exchange Online returned no readable response, so Unified Audit Logging was not evaluated."
            )

        if "PSError" in data:
            reason, hint, error_code, required_scope, api_error = ps_error_reason(data.get("PSError"))
            return not_evaluated(reason, input_summary={"psError": True}, hint=hint, error_code=error_code,
                                 required_scope=required_scope, api_error=api_error)

        status = http_status(data)
        if data.get("error") or status >= 400:
            if status:
                reason = ("The Spektrum Exchange collector returned HTTP " + str(status)
                          + ", so Unified Audit Logging was not evaluated.")
            else:
                reason = ("The Spektrum Exchange collector returned an error, so Unified Audit "
                          "Logging was not evaluated.")
            return not_evaluated(reason, input_summary={"httpStatus": status})

        if data.get("success") is not True:
            return not_evaluated(
                "The Exchange Online audit log configuration read did not report success, so Unified "
                "Audit Logging was not evaluated."
            )

        if FIELD not in data or data.get(FIELD) is None:
            return not_evaluated(
                "Exchange Online did not return UnifiedAuditLogIngestionEnabled, so Unified Audit "
                "Logging was not evaluated.",
                input_summary={"fieldPresent": FIELD in data}
            )

        value = data.get(FIELD)
        summary = {FIELD: value}

        if not isinstance(value, bool):
            kind = "text" if isinstance(value, str) else "a non-boolean value"
            return not_evaluated(
                "Exchange Online returned UnifiedAuditLogIngestionEnabled as " + kind
                + ", not true or false, so Unified Audit Logging was not evaluated.",
                input_summary={"fieldType": kind}
            )

        if value:
            return create_response(
                result=verdict(True),
                validation=validation,
                pass_reasons=["Exchange Online reports UnifiedAuditLogIngestionEnabled = True, so Unified "
                              "Audit Logging is on for this tenant."],
                input_summary=summary
            )

        return create_response(
            result=verdict(False),
            validation=validation,
            fail_reasons=["Exchange Online reports UnifiedAuditLogIngestionEnabled = False, so Unified "
                          "Audit Logging is off for this tenant."],
            recommendations=[ENABLE_HINT],
            input_summary=summary
        )

    except Exception as e:
        return not_evaluated(
            "The audit log configuration response could not be read, so Unified Audit Logging was not evaluated.",
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)]
        )
