"""CSP-005 / ENG-1291: Unified Audit Logging from Exchange Online Get-AdminAuditLogConfig.

isunifiedauditloggingenabled_exo.py reads the cert Lambda output of GetAdminAuditLogConfig-Cert.ps1.
True only from success=true and UnifiedAuditLogIngestionEnabled = boolean true; False only from the
boolean false; everything else is None with dataCollection.status "error" (Not evaluated).
All payloads are synthetic.
"""
import importlib.util
import json
import pathlib

import pytest

HERE = pathlib.Path(__file__).parent
KEY = "isUnifiedAuditLoggingEnabled"
ALIAS = "isUnifiedAuditLogEnabled"
SENTINEL = "DO-NOT-ECHO-VENDOR-TEXT"


def load():
    spec = importlib.util.spec_from_file_location("ual_exo", HERE / "isunifiedauditloggingenabled_exo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(body):
    return load().transform(body)


def script(**fields):
    body = {"collectedAt": "2026-01-01T00:00:00Z", "success": True, "organizationDomain": "contoso.example"}
    body.update(fields)
    return body


def lambda_wrap(output):
    """The shape Integration-Service hands the transform: the Lambda body under apiResponse."""
    return {"apiResponse": {"Success": True, "Output": output, "Error": ""}}


def assert_not_evaluated(out, reason_fragment):
    assert out["transformedResponse"] == {KEY: None, ALIAS: None}
    collection = out["additionalInfo"]["dataCollection"]
    assert collection["status"] == "error"
    assert any(reason_fragment in e for e in collection["errors"]), collection["errors"]
    assert any("Get-AdminAuditLogConfig" in r for r in out["additionalInfo"]["evaluation"]["recommendations"])
    assert SENTINEL not in json.dumps(out)


def test_true_only_from_boolean_true():
    out = run(lambda_wrap(script(unifiedAuditLogIngestionEnabled=True)))
    assert out["transformedResponse"] == {KEY: True, ALIAS: True}
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert out["additionalInfo"]["evaluation"]["passReasons"]
    assert "contoso" not in json.dumps(out)


def test_false_only_from_boolean_false():
    out = run(lambda_wrap(script(unifiedAuditLogIngestionEnabled=False)))
    assert out["transformedResponse"] == {KEY: False, ALIAS: False}
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert out["additionalInfo"]["evaluation"]["failReasons"]
    assert any("Start recording" in r for r in out["additionalInfo"]["evaluation"]["recommendations"])


def test_unwrapped_script_output_and_json_string_are_read():
    body = script(unifiedAuditLogIngestionEnabled=True)
    assert run(body)["transformedResponse"][KEY] is True
    assert run(json.dumps(lambda_wrap(body)))["transformedResponse"][KEY] is True
    assert run(json.dumps(body).encode("utf-8"))["transformedResponse"][KEY] is True


@pytest.mark.parametrize("ps_error, fragment", [
    ("Failed to connect to Exchange Online: " + SENTINEL, "could not connect to Exchange Online"),
    ("The term 'Get-AdminAuditLogConfig' is not recognized " + SENTINEL, "role may not include audit log"),
    ("Microsoft token request failed for scope x. " + SENTINEL, "sign-in token"),
    ("Something else went wrong " + SENTINEL, "returned an error"),
])
def test_ps_error_is_not_evaluated_and_names_cause(ps_error, fragment):
    body = {"collectedAt": "2026-01-01T00:00:00Z", "success": False, "organizationDomain": None,
            "PSError": ps_error}
    assert_not_evaluated(run(lambda_wrap(body)), fragment)


def test_ps_error_wins_even_if_success_and_value_present():
    body = script(unifiedAuditLogIngestionEnabled=True, PSError=SENTINEL)
    assert_not_evaluated(run(body), "returned an error")


@pytest.mark.parametrize("body, fragment", [
    ({"error": "ScriptPath not allowed"}, "collector returned an error"),
    ({"error": "Internal error", "statusCode": 500}, "HTTP 500"),
    ({"vendorStatus": 502, "detail": SENTINEL}, "HTTP 502"),
])
def test_lambda_or_collector_error_body_is_not_evaluated(body, fragment):
    assert_not_evaluated(run({"apiResponse": body}), fragment)


@pytest.mark.parametrize("success", [False, None, "true", 1])
def test_success_not_true_is_not_evaluated(success):
    body = script(unifiedAuditLogIngestionEnabled=True)
    body["success"] = success
    assert_not_evaluated(run(lambda_wrap(body)), "did not report success")


def test_missing_success_is_not_evaluated():
    body = script(unifiedAuditLogIngestionEnabled=True)
    del body["success"]
    assert_not_evaluated(run(lambda_wrap(body)), "did not report success")


@pytest.mark.parametrize("fields", [{}, {"unifiedAuditLogIngestionEnabled": None}])
def test_missing_or_null_field_is_not_evaluated(fields):
    assert_not_evaluated(run(lambda_wrap(script(**fields))), "did not return UnifiedAuditLogIngestionEnabled")


@pytest.mark.parametrize("value, fragment", [
    ("True", "as text"),
    ("false", "as text"),
    (1, "non-boolean"),
    (0, "non-boolean"),
    ([True], "non-boolean"),
])
def test_non_boolean_value_is_not_evaluated(value, fragment):
    assert_not_evaluated(run(lambda_wrap(script(unifiedAuditLogIngestionEnabled=value))), fragment)


@pytest.mark.parametrize("body", [None, [], "not json", {"apiResponse": {"Success": True, "Output": "plain text"}}])
def test_unreadable_body_is_not_evaluated(body):
    out = run(body)
    assert out["transformedResponse"] == {KEY: None, ALIAS: None}
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"


def test_failed_validation_is_not_evaluated():
    out = run({"data": script(unifiedAuditLogIngestionEnabled=True),
               "validation": {"status": "failed", "errors": ["bad"], "warnings": []}})
    assert_not_evaluated(out, "could not be validated")


def test_envelope_matches_graph_transform():
    """Same output envelope as isunifiedauditloggingenabled.py, so the evaluator reads both the same way."""
    out = run(lambda_wrap(script(unifiedAuditLogIngestionEnabled=True)))
    info = out["additionalInfo"]
    assert set(info) == {"dataCollection", "validation", "transformation", "evaluation", "metadata"}
    assert info["metadata"]["transformationId"] == KEY
    assert info["metadata"]["schemaVersion"] == "1.0"


# Routing: a permission the customer grants is reported as scope_not_granted with the exact grant,
# the same machine contract as the sibling One-Click Exchange checks. Synthetic, non-UUID app id.
EXAMPLE_APP_ID = "example-app-401-404"
EXO_ROLE_REFUSAL = (
    "Failed to connect to Exchange Online: The role assigned to application " + EXAMPLE_APP_ID + " "
    "isn't supported in this scenario. Please check online documentation for assigning "
    "correct Directory Roles to Azure AD Application for EXO App-Only Authentication."
)


def ps_body(ps_error):
    return lambda_wrap({"collectedAt": "2026-01-01T00:00:00Z", "success": False,
                        "organizationDomain": None, "PSError": ps_error})


def test_exo_app_only_role_refusal_is_scope_not_granted_global_reader():
    out = run(ps_body(EXO_ROLE_REFUSAL))
    assert_not_evaluated(out, "Exchange access is not complete")
    collection = out["additionalInfo"]["dataCollection"]
    assert collection["errorCode"] == "scope_not_granted"
    assert collection["requiredScope"] == (
        "Global Reader (Microsoft Entra directory role) assigned to the Spektrum application")
    assert EXAMPLE_APP_ID not in json.dumps(out)


def test_exo_role_refusal_matches_sibling_contract():
    """Same api error text and required scope as isantiphishingenabled_oneclick.py, so one grant clears both."""
    sibling = HERE.parent / "874a78ff-2ca3-4c0e-ab86-19277536ac87" / "isantiphishingenabled_oneclick.py"
    spec = importlib.util.spec_from_file_location("antiphish_oneclick", sibling)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    ours = run(ps_body(EXO_ROLE_REFUSAL))["additionalInfo"]["dataCollection"]
    theirs = module.transform({"Output": {"PSError": EXO_ROLE_REFUSAL}})["additionalInfo"]["dataCollection"]
    assert ours["errors"] == theirs["errors"]
    assert ours["errorCode"] == theirs["errorCode"]
    assert ours["requiredScope"] == theirs["requiredScope"]


@pytest.mark.parametrize("ps_error", [
    "The term 'Get-AdminAuditLogConfig' is not recognized as a name of a cmdlet " + SENTINEL,
    "Get-AdminAuditLogConfig: access denied " + SENTINEL,
])
def test_cmdlet_not_available_is_scope_not_granted_audit_role(ps_error):
    out = run(ps_body(ps_error))
    assert_not_evaluated(out, "role may not include audit log")
    collection = out["additionalInfo"]["dataCollection"]
    assert collection["errorCode"] == "scope_not_granted"
    assert collection["requiredScope"] == (
        "View-Only Audit Logs (Exchange Online role) assigned to the Spektrum application")


@pytest.mark.parametrize("ps_error", [
    "Failed to connect to Exchange Online: " + SENTINEL,
    "Microsoft token request failed for scope x. " + SENTINEL,
    "Something else went wrong " + SENTINEL,
])
def test_other_ps_errors_carry_no_error_code(ps_error):
    collection = run(ps_body(ps_error))["additionalInfo"]["dataCollection"]
    assert collection["status"] == "error"
    assert "errorCode" not in collection and "requiredScope" not in collection


@pytest.mark.parametrize("body", [
    {"error": "ScriptPath not allowed", "statusCode": 403},
    {"vendorStatus": 502},
])
def test_collector_errors_stay_ours(body):
    """A Lambda 403 (script not allowlisted) is our deploy, not the customer's grant."""
    collection = run({"apiResponse": body})["additionalInfo"]["dataCollection"]
    assert "errorCode" not in collection


def test_verdicts_carry_no_error_code():
    for value in (True, False):
        collection = run(lambda_wrap(script(unifiedAuditLogIngestionEnabled=value)))["additionalInfo"]["dataCollection"]
        assert collection == {"status": "success", "errors": []}
