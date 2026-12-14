"""
Transformation: isSAMLEnforced
Vendor: AWS
Category: Identity / SSO

Reads the IAM SAML provider list (ListSAMLProvidersResponse) and the IAM credential report
(`credentialReport`, GetCredentialReport: a base64 CSV in Content).
  * False: the providers read succeeded with no provider; or every provider has expired; or a valid provider
    exists but at least one non-root IAM user has a console password (password_enabled true). The reason names
    the count, never a user name.
  * True: a valid provider exists and no non-root IAM user has a console password, so sign-in goes through SAML.
  * None (not evaluated): the providers read is absent or unrecognised; a provider has no readable ValidUntil
    and none is valid; or a valid provider exists and the credential report is absent, denied, errored, not yet
    generated (HTTP 410, ReportInProgress), or has an unrecognised shape. A report that is not ready is never a
    failure.
The root user is skipped: it is judged by the root-account checks, not here.
"""

import json
from datetime import datetime

B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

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


def step_error(value):
    """The stepError marker of a continueOnError step (recorded under its output key), or None."""
    if isinstance(value, dict):
        if value.get("stepError"):
            return value
        inner = value.get("apiResponse")
        if isinstance(inner, dict) and inner.get("stepError"):
            return inner
    return None


def find_key(data, wanted, depth):
    """The first dict, searched breadth-limited, that holds `wanted`."""
    if depth < 0:
        return None
    if isinstance(data, dict):
        if wanted in data:
            return data
        for value in data.values():
            if isinstance(value, dict):
                hit = find_key(value, wanted, depth - 1)
                if hit is not None:
                    return hit
    return None


def b64_decode(text):
    """base64 to text by hand: the sandbox cannot import base64."""
    clean = "".join([c for c in text if c not in "\r\n\t "])
    if len(clean) % 4 != 0:
        raise ValueError("not valid base64")
    out = []
    for i in range(0, len(clean), 4):
        chunk = clean[i:i + 4]
        pad = chunk.count("=")
        vals = []
        for c in chunk:
            pos = 0 if c == "=" else B64_ALPHABET.find(c)
            if pos < 0:
                raise ValueError("not valid base64")
            vals.append(pos)
        n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3]
        out.extend([(n >> 16) & 255, (n >> 8) & 255, n & 255][:3 - pad])
    return bytes(out).decode("utf-8", "ignore")


def password_users(report):
    """(count of non-root users with a console password, users seen, None) or (None, 0, reason)
    when the report is not usable. The user column can hold commas, so the columns after it are
    read from the right."""
    if report is None:
        return None, 0, "the response has no credential report read, so IAM console passwords were not read"
    marker = step_error(report)
    if marker is not None:
        code = marker.get("statusCode")
        if code == 410:
            return None, 0, "the IAM credential report is not generated yet (HTTP 410); it is not a failure"
        return None, 0, ("the IAM credential report read failed" +
                         (" (HTTP " + str(code) + ")" if isinstance(code, int) else "") +
                         ", so IAM console passwords were not read")
    holder = find_key(report, "Content", 4)
    if holder is None or not isinstance(holder.get("Content"), str) or not holder["Content"].strip():
        return None, 0, "the IAM credential report has no Content (not ready or an unrecognised shape)"
    try:
        content = holder["Content"].strip()
        text = content if content.startswith("user,") else b64_decode(content)
    except ValueError:
        return None, 0, "the IAM credential report Content is not valid base64"
    lines = [ln for ln in text.replace("\r\n", "\n").split("\n") if ln.strip()]
    if not lines or not lines[0].startswith("user,"):
        return None, 0, "the IAM credential report has no CSV header"
    header = lines[0].split(",")
    if "password_enabled" not in header:
        return None, 0, "the IAM credential report has no password_enabled column"
    from_right = header.index("password_enabled") - len(header)
    with_password = 0
    users = 0
    for line in lines[1:]:
        values = line.split(",")
        if len(values) < len(header) or values[0] == "<root_account>":
            if len(values) < len(header):
                return None, 0, "the IAM credential report has an incomplete row"
            continue
        flag = values[from_right].strip().lower()
        if flag not in ("true", "false"):
            return None, 0, "the IAM credential report has a password_enabled value that is not true or false"
        users += 1
        if flag == "true":
            with_password += 1
    return with_password, users, None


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
        if not saml_providers:
            return create_response(
                result={criteriaKey: False},
                validation=validation,
                fail_reasons=["No IAM SAML provider is configured"],
                recommendations=["Configure SAML single sign-on and stop IAM users signing in with passwords"],
                input_summary=summary
            )
        if not valid_providers and undated_providers:
            unproven = (f"{len(undated_providers)} SAML provider(s) have no readable ValidUntil, so whether any is "
                        "still valid is not known")
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                api_errors=[unproven],
                fail_reasons=["Not measured: " + unproven],
                input_summary=summary
            )
        if not valid_providers:
            return create_response(
                result={criteriaKey: False},
                validation=validation,
                fail_reasons=[f"All SAML providers have expired ({len(expired_providers)} expired)"],
                recommendations=["Renew the SAML identity provider metadata, or remove expired providers"],
                input_summary=summary
            )

        # A valid provider shows SAML is available; enforcement needs IAM users to have no console password.
        with_password, users, problem = password_users(data.get("credentialReport"))
        if problem:
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                api_errors=["Not measured: " + problem],
                fail_reasons=["Not measured: " + problem],
                input_summary=summary
            )
        summary["iamUsersChecked"] = users
        summary["iamUsersWithPassword"] = with_password
        if with_password:
            return create_response(
                result={criteriaKey: False},
                validation=validation,
                fail_reasons=[f"{with_password} of {users} IAM user(s) have a console password, so sign-in is not "
                              "limited to SAML"],
                recommendations=["Remove console passwords from IAM users and sign in through SAML"],
                input_summary=summary
            )
        return create_response(
            result={criteriaKey: True},
            validation=validation,
            pass_reasons=[f"{len(valid_providers)} valid SAML provider(s) and none of {users} IAM user(s) has a "
                          "console password"],
            input_summary=summary
        )

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            fail_reasons=[f"Transformation error: {str(e)}"]
        )
