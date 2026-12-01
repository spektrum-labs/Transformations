"""
Transformation: isPhishingResistantOnlyEnabled
Vendor: Okta (also Okta - Application)   Method: workflow getAuthenticatorPosture (GET /api/v1/authenticators and
each authenticator's methods; scope okta.authenticators.read). The legacy GET /api/v1/org/factors read is not evidence.

Requirement asked: "Only phishing-resistant MFA is enabled" (CSP-001, CMMC IA.L2-3.5.4).

Value (the authenticators list only; see below):
- True: a passkey (WebAuthn) or smart card authenticator is ACTIVE and no phishable authenticator or method is.
- False: a phishable authenticator or method is ACTIVE, or no phishing-resistant authenticator is.
- None (not evaluated, additionalInfo.dataCollection.status "error"): see below, and whenever only the legacy
  GET /api/v1/org/factors list arrives. That list is a frozen Classic catalogue on an Identity Engine org and is
  no evidence either way, so it never passes or fails; the reason names the method mismatch. The definition row
  should call getAuthenticatorPosture, not getEstateSecondFactors.

Identity Engine (workflow getAuthenticatorPosture: GET /api/v1/authenticators -> authenticators, and
GET /api/v1/authenticators/{id}/methods -> authenticatorMethods, one list per authenticator, same order):
on an Identity Engine org /api/v1/org/factors is a frozen Classic catalogue that can disagree with what Okta
enforces, so when the input carries an authenticators list it is graded instead, and the factor list is not read:
- Phishable when ACTIVE: Phone (SMS or voice); Email or security question when allowed for sign-in; Okta Verify
  push or one-time code (totp); any OTP authenticator (Google Authenticator, custom OTP, RSA, Symantec, YubiKey
  OTP, Duo, on-prem MFA).
- Not counted: Email or security question with settings.allowedFor "recovery" (or "none"); Password.
- Phishing-resistant: WebAuthn / passkeys, smart card. Okta FastPass (Okta Verify signed_nonce) is phishing-resistant only
  under a policy that requires it, which these settings do not show: with no phishable method it reads None.
- None: an error body, an empty or unreadable authenticator list, Okta Verify ACTIVE with an unreadable method
  list, an ACTIVE authenticator this file does not recognise, an authenticator row whose status is missing, not a
  string or not ACTIVE/INACTIVE, or an Okta Verify method entry that is not an object or has no readable type or
  status (and nothing phishable is ACTIVE). Only an explicit INACTIVE switches a row off.
Authenticators are recognised by their Okta key (webauthn, smart_card_idp, okta_verify, ...), else by a type no other
authenticator shares (password, email, phone, security_question); never by display name. A custom authenticator
(custom_app) or a body without keys is unclassified, so it reads None unless something phishable is ACTIVE.
"""
import json
from datetime import datetime


def extract_input(input_data):
    """Extract data and validation from input, handling enriched + legacy formats."""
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


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    """Create the standardized 5-section transformation response."""
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    response_metadata = {
        "evaluatedAt": datetime.utcnow().isoformat() + "Z",
        "schemaVersion": "2.0",
    }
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


FACTOR_STATUSES = ["ACTIVE", "INACTIVE", "NOT_SETUP", "PENDING_ACTIVATION"]
KEY = "isPhishingResistantOnlyEnabled"
META = {"transformationId": KEY, "vendor": "Okta", "category": "iam"}


def factor_list(data):
    """Return the org factor list, or None when the body is not one."""
    if isinstance(data, (str, bytes)):
        try:
            data = json.loads(data.decode("utf-8") if isinstance(data, bytes) else data)
        except Exception:
            return None
    if isinstance(data, dict):
        for k in ("apiResponse", "factors", "rawResponse", "data"):
            if isinstance(data.get(k), list):
                data = data[k]
                break
    if not isinstance(data, list) or not data:
        return None
    for f in data:
        if not isinstance(f, dict) or not f.get("factorType") or f.get("status") not in FACTOR_STATUSES:
            return None
    return data


def unevaluated_response(validation, message, summary=None):
    return create_response(
        result={KEY: None, "phishResistantActiveCount": None, "phishableActiveCount": None},
        validation=validation,
        api_errors=[message],
        fail_reasons=[message],
        input_summary=summary or {},
        metadata=META,
    )


OTP_KEYS = ["google_otp", "custom_otp", "rsa_token", "symantec_vip", "yubikey_token", "duo", "onprem_mfa"]
KEY_KINDS = {"okta_password": "password", "okta_verify": "okta_verify", "okta_email": "email",
             "security_question": "question", "phone_number": "phone", "webauthn": "webauthn",
             "smart_card_idp": "smart_card"}
# Okta types shared by no other kind; "app", "security_key" and "federated" are shared (custom_app, yubikey_token,
# rsa_token, external_idp), so they classify nothing on their own.
TYPE_KINDS = {"password": "password", "email": "email", "security_question": "question", "phone": "phone"}
RECOVERY_ONLY = ["recovery", "none"]


def authenticator_posture(data):
    """The getAuthenticatorPosture body (a dict with an authenticators key), or None when the input is not one."""
    for attempt in range(4):
        if not isinstance(data, dict):
            return None
        if "authenticators" in data:
            return data
        nested = None
        for k in ("data", "apiResponse", "response", "result", "Output"):
            if isinstance(data.get(k), dict):
                nested = data[k]
                break
        data = nested
    return None


def objects(item, strict=True):
    """A list of objects, or None when the entry is an error body or unreadable. With strict False a list is
    returned as is, so the caller can see (and not trust) a non-object entry."""
    for attempt in range(4):
        if isinstance(item, list):
            return item if not strict or all(isinstance(x, dict) for x in item) else None
        if not isinstance(item, dict) or item.get("errorCode") or item.get("errorSummary") or item.get("error"):
            return None
        nested = None
        for k in ("apiResponse", "rawResponse", "response", "result", "data"):
            if k in item:
                nested = item[k]
                break
        item = nested
    return None


def kind(a):
    """What an authenticator is, from its Okta key, else an unshared type; never from its display name, which an
    admin sets freely (a custom authenticator named "Biometric Push" is not WebAuthn)."""
    key = str(a.get("key") or "").lower()
    if key in KEY_KINDS:
        return KEY_KINDS[key]
    if key in OTP_KEYS:
        return "otp"
    return TYPE_KINDS.get(str(a.get("type") or "").lower(), "unknown")


def grade_authenticators(data, validation):
    err = [k for k in ("errorCode", "errorSummary", "error") if data.get(k)]
    authenticators = objects(data.get("authenticators"))
    if err or not authenticators:
        return unevaluated_response(validation, "No Okta authenticator list in the response (GET /api/v1/authenticators); "
                                                "whether only phishing-resistant authenticators are enabled cannot be judged.")
    methods = data.get("authenticatorMethods")
    aligned = isinstance(methods, list) and len(methods) == len(authenticators)
    resistant, phishable, unknown, fastpass, active_names = [], [], [], False, []
    for i in range(len(authenticators)):
        a = authenticators[i]
        status = a.get("status")
        status = status.upper() if isinstance(status, str) else ""
        if status == "INACTIVE":
            continue
        k = kind(a)
        name = str(a.get("name") or a.get("key") or a.get("type") or "unnamed")[:60]
        settings = a.get("settings") if isinstance(a.get("settings"), dict) else {}
        allowed = str(settings.get("allowedFor") or "").lower()
        if status != "ACTIVE":
            # Only an explicit INACTIVE excludes a row; a missing or unrecognised status is unknown, never off.
            if k != "password" and not (k in ("email", "question") and allowed in RECOVERY_ONLY):
                unknown.append(name)
            continue
        active_names.append(name)
        if k == "password":
            continue
        if k in ("email", "question"):
            if allowed not in RECOVERY_ONLY:
                phishable.append(("Email" if k == "email" else "Security question") + " sign-in")
        elif k == "phone":
            phishable.append("Phone (SMS or voice)")
        elif k == "otp":
            phishable.append(name)
        elif k in ("webauthn", "smart_card"):
            resistant.append(name)
        elif k == "okta_verify":
            ov = objects(methods[i], False) if aligned else None
            if not ov:
                return unevaluated_response(validation, "Okta Verify is ACTIVE, but its method list could not be read, "
                                                        "so whether push or one-time codes are on cannot be judged.")
            on = []
            for x in ov:
                mtype = x.get("type") if isinstance(x, dict) else None
                mstatus = x.get("status") if isinstance(x, dict) else None
                mstatus = mstatus.upper() if isinstance(mstatus, str) else ""
                if not isinstance(mtype, str) or not mtype or mstatus not in ("ACTIVE", "INACTIVE"):
                    unknown.append(name + " (method without a readable type or status)")
                elif mstatus == "ACTIVE":
                    t = mtype.lower()
                    if t in ("push", "totp", "otp", "sms", "voice", "signed_nonce"):
                        on.append(t)
                    else:
                        # Okta documents push, totp and signed_nonce; anything else (or another
                        # authenticator's methods in this slot) is not evidence either way.
                        unknown.append(name + " (unrecognised method " + mtype[:30] + ")")
            if "push" in on:
                phishable.append("Okta Verify push")
            if "totp" in on:
                phishable.append("Okta Verify one-time code")
            phishable.extend(["Okta Verify " + t + " method" for t in on if t in ("otp", "sms", "voice")])
            fastpass = fastpass or "signed_nonce" in on
        else:
            unknown.append(name)
    summary = {"source": "authenticators", "totalAuthenticators": len(authenticators),
               "activeAuthenticators": active_names, "phishResistantActiveCount": len(resistant),
               "phishableActiveCount": len(phishable), "fastPassActive": fastpass}
    if not phishable and unknown:
        return unevaluated_response(validation, "No phishable authenticator is ACTIVE, but the authenticator(s) "
                                    + ", ".join(unknown) + " have no readable status or could not be classified.", summary)
    if not phishable and fastpass:
        return unevaluated_response(
            validation, "Okta FastPass is ACTIVE. FastPass is phishing-resistant only when an authentication policy "
                        "rule requires phishing resistance, which the authenticator settings do not show; no phishable "
                        "authenticator is ACTIVE.", summary)
    passed = bool(resistant) and not phishable
    pass_reasons, fail_reasons, recommendations = [], [], []
    if passed:
        pass_reasons.append("Only phishing-resistant authenticators are ACTIVE: " + ", ".join(resistant) + ".")
    elif phishable:
        fail_reasons.extend([p + " is enabled; a real-time phishing proxy can relay it." for p in phishable])
        recommendations.append("Turn off the phishable authenticators and methods (Phone, Okta Verify push and "
                               "one-time code, OTP apps and tokens) and set Email and security question to recovery "
                               "only, so only passkeys (WebAuthn) or smart card remain for sign-in.")
    else:
        fail_reasons.append("No phishing-resistant authenticator (passkey/WebAuthn, smart card) is ACTIVE.")
        recommendations.append("Activate passkeys (WebAuthn) or smart card authentication.")
    return create_response(
        result={KEY: passed, "phishResistantActiveCount": len(resistant), "phishableActiveCount": len(phishable),
                "activePhishResistantFactors": resistant, "activePhishableFactors": phishable},
        validation=validation,
        pass_reasons=pass_reasons,
        fail_reasons=fail_reasons,
        recommendations=recommendations,
        input_summary=summary,
        metadata=META,
    )


def transform(input):
    try:
        if isinstance(input, (str, bytes)):
            input = json.loads(input.decode("utf-8") if isinstance(input, bytes) else input)
        data, validation = extract_input(input)
        posture = authenticator_posture(data)
        factors = factor_list(data)
    except Exception as error:
        return unevaluated_response({"status": "failed", "errors": [str(error)[:200]], "warnings": []},
                                    "The Okta org factor list could not be parsed.")
    if str(validation.get("status") or "").lower() == "failed":
        return unevaluated_response(validation, "Input validation failed; the factor list is not evidence.")
    if posture is not None:
        try:
            return grade_authenticators(posture, validation)
        except Exception as error:
            return unevaluated_response({"status": "failed", "errors": [str(error)[:200]], "warnings": []},
                                        "The Okta authenticator list could not be parsed.")
    if factors is None:
        return unevaluated_response(validation, "No Okta authenticator list or org factor list in the response; "
                                                "whether only phishing-resistant authenticators are enabled cannot be judged.")
    # The legacy list is frozen on an Identity Engine org (it can show sms ACTIVE while the Phone authenticator is
    # INACTIVE, or a phishing-resistant factor ACTIVE that the policies do not use), so it is no evidence either way.
    return unevaluated_response(
        validation, "Method mismatch: only the legacy org factor list (GET /api/v1/org/factors) was read. On an "
                    "Identity Engine org it is a frozen catalogue that can disagree with the enabled authenticators, "
                    "so it is not used to pass or fail this check; read GET /api/v1/authenticators (workflow "
                    "getAuthenticatorPosture).", {"totalFactors": len(factors)})
