"""
Transformation: isSAMLEnforced
Vendor: AWS
Category: Identity / SSO

Reads IAM ListSAMLProviders. A provider that is configured and in date shows SAML federation is
available, not that it is enforced: IAM users can still sign in to the console with a password, and
this body carries no credential report to show that none do. So:
  * every provider expired: False (no IAM SAML federation can be in force);
  * no provider: None, because single sign-on may run through IAM Identity Center, which is not read;
  * a provider with a missing or unreadable ValidUntil (and none valid): None;
  * at least one valid provider: None (not measured), because enforcement is not shown.
"""

import json
from datetime import datetime

#: The criterion this file answers; a None value is reported as not measured.
CRITERIA_KEY = "isSAMLEnforced"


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
                "transformationId": "isSAMLEnforced",
                "vendor": "AWS",
                "category": "Identity"
            }
        }
    }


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

        pass_reasons = []
        fail_reasons = []
        recommendations = []

        # Extract SAML providers. Only a ListSAMLProviders response is a reading; an account with no
        # provider returns an empty <SAMLProviderList/>, which parses to None and is a measured "none".
        saml_response = data.get("ListSAMLProvidersResponse") if isinstance(data, dict) else None
        saml_result = saml_response.get("ListSAMLProvidersResult") if isinstance(saml_response, dict) else None
        if not isinstance(saml_result, dict):
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                api_errors=["Response has no ListSAMLProvidersResult; the IAM SAML providers were not read"],
                fail_reasons=["Not measured: " + "Response has no ListSAMLProvidersResult; the IAM SAML providers were not read"],
                recommendations=["Confirm the AWS credential can call the describe APIs and that each returned a 2xx body."]
            )

        saml_provider_list = saml_result.get("SAMLProviderList") or {}
        saml_providers = saml_provider_list.get("member", []) if isinstance(saml_provider_list, dict) else saml_provider_list
        if saml_providers is None:
            saml_providers = []

        if isinstance(saml_providers, dict):
            saml_providers = [saml_providers]

        valid_providers = []
        expired_providers = []

        def parse_iso_date(date_str):
            """Parse ISO 8601 date without using strptime or map (not available in RestrictedPython)."""
            try:
                # Format: "2026-01-26T11:26:33Z" or "2026-01-26T11:26:33.123Z"
                date_str = date_str.replace("Z", "").split(".")[0]  # Remove Z and microseconds
                date_part, time_part = date_str.split("T")
                date_parts = date_part.split("-")
                time_parts = time_part.split(":")
                year, month, day = int(date_parts[0]), int(date_parts[1]), int(date_parts[2])
                hour, minute, second = int(time_parts[0]), int(time_parts[1]), int(time_parts[2])
                return datetime(year, month, day, hour, minute, second)
            except (ValueError, AttributeError, IndexError):
                return None

        undated_providers = []
        for provider in saml_providers:
            if not isinstance(provider, dict):
                undated_providers.append("unknown")
                continue
            provider_arn = provider.get("Arn", "unknown")
            valid_until_date = parse_iso_date(provider.get("ValidUntil")) if isinstance(provider.get("ValidUntil"), str) else None
            if valid_until_date is None:
                undated_providers.append(provider_arn)
            elif valid_until_date > datetime.utcnow():
                valid_providers.append(provider_arn)
            else:
                expired_providers.append(provider_arn)

        summary = {
            "totalProviders": len(saml_providers),
            "validProviders": len(valid_providers),
            "expiredProviders": len(expired_providers),
            "providersWithoutValidUntil": len(undated_providers)
        }
        unproven = None
        if not saml_providers:
            unproven = ("No IAM SAML provider is configured, but single sign-on may run through IAM Identity Center, "
                        "which this response does not read, so SAML enforcement was not measured")
        elif valid_providers:
            # A valid provider is "configured", not "enforced": password sign-in by IAM users was not read.
            unproven = (f"{len(valid_providers)} valid SAML provider(s) are configured, but the response carries no "
                        "credential report, so it cannot show that IAM users do not sign in with a console password; "
                        "SAML enforcement was not measured")
        elif undated_providers:
            unproven = (f"{len(undated_providers)} SAML provider(s) have no readable ValidUntil, so whether any is "
                        "still valid is not known")
        if unproven:
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                api_errors=[unproven],
                fail_reasons=["Not measured: " + unproven],
                input_summary=summary
            )

        return create_response(
            result={criteriaKey: False},
            validation=validation,
            fail_reasons=[f"All SAML providers have expired ({len(expired_providers)} expired)"],
            recommendations=["Renew the SAML identity provider metadata, or remove expired providers"],
            input_summary=summary
        )

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            fail_reasons=[f"Transformation error: {str(e)}"]
        )
