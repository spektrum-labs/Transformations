"""
Transformation: isEmailWarningTagsEnabled
Vendor: Proofpoint  |  Product: Proofpoint Essentials  |  Category: Email Security

Integration-Service workflow getWarningTagPosture:
  GET /api/v1/me                         (who the login is: organization or partner admin)
  GET /api/v1/orgs/{domain}              (active, package, licences, domains)
  GET /api/v1/orgs/{domain}/email-tagging (email_warning_tags)
  API guide: https://us1.proofpointessentials.com/api/v1/docs/index.php
  API specification: https://us1.proofpointessentials.com/api/v1/docs/specification.php

True when email warning tags are enabled and the external sender tag is on, so recipients see a
warning on mail from outside the organization. False when warning tags are off, or on without
the external sender tag. The live email-tagging resource does not return email_warning_tags.is_enabled;
then the external sender tag is the evidence, and a pass also needs a licensing package that includes
email warning tags (FEATURE_PACKAGES): a package without them is False, an unrecognised package is null.

Fail closed: an error, 401/403, empty or unrecognised read, a partner login, or a login for a
different organization is null with dataCollection status "error" (Not evaluated), never a pass.
"""

import json
from datetime import datetime, timezone

VENDOR = "Proofpoint"
PRODUCT = "Proofpoint Essentials"
CATEGORY = "Email Security"
LEG_KEYS = ("me", "organization", "features", "licensing", "inboundReport", "emailTagging", "dkim")
PARTNER_ENTITY_TYPES = ("oem_partner", "strategic_partner", "channel")
PARTNER_USER_TYPES = ("oem_partner_admin", "strategic_partner_admin", "channel_admin")
PACKAGES = ("beginner", "business", "business_plus", "advanced", "advanced_plus", "professional",
            "professional_plus")
# Which licensing packages include a feature: the Features table of the Proofpoint Essentials
# API guide (https://us1.proofpointessentials.com/api/v1/docs/index.php#features).
FEATURE_PACKAGES = {
    "attachment_defense": ("business", "business_plus", "advanced", "advanced_plus", "professional",
                           "professional_plus"),
    "attachment_defense_sandboxing": ("advanced", "advanced_plus", "professional", "professional_plus"),
    "url_defense": ("business", "business_plus", "advanced", "advanced_plus", "professional",
                    "professional_plus"),
    "anti_spoofing": PACKAGES,
    "email_warning_tags": ("advanced_plus", "professional_plus"),
    "automatic_remediation": ("advanced_plus", "professional_plus"),
}
WRAPPERS = ("data", "response", "result", "apiResponse", "Output")


def parse(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    if isinstance(value, str):
        value = json.loads(value) if value.strip() else None
    return value


def find_legs(data):
    """The merged workflow output: a dict carrying the workflow's leg keys, possibly under the
    usual Integration-Service wrappers."""
    for depth in range(6):
        if not isinstance(data, dict):
            return None
        for key in LEG_KEYS:
            if key in data:
                return data
        nxt = None
        for key in WRAPPERS:
            if isinstance(data.get(key), dict):
                nxt = data[key]
                break
        if nxt is None:
            return None
        data = nxt
    return None


def as_int(value):
    """A count, from a number or a digit string (stored responses carry every leaf as a string)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value == int(value):
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def flag(value):
    """True / False from a boolean or its documented string forms; None for anything else.
    The Essentials features resource says its values are strings "to allow for multiple data
    types", so "false" must read as off, never as a non-empty (truthy) string."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return value == 1
        return None
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("true", "1", "yes", "on", "enabled"):
            return True
        if text in ("false", "0", "no", "off", "disabled"):
            return False
    return None


def error_text(body):
    """Why a leg body is an error, or None. Integration-Service error envelopes, HTTP status
    envelopes (401 and 403 included) and Proofpoint error bodies all count."""
    if body is None:
        return "not returned"
    if not isinstance(body, dict):
        return "not an object"
    if body.get("error") is True or body.get("errorType"):
        return ("Integration-Service error " + str(body.get("statusCode") or "") + ": " +
                str(body.get("message") or body.get("errorMessage") or "")[:200]).strip()
    for key in ("statusCode", "status_code", "status"):
        code = as_int(body.get(key))
        if code is not None and code >= 400:
            return "HTTP " + str(code)
    if str(body.get("status") or "").lower() == "error":
        return "error: " + str(body.get("message") or "")[:200]
    if body.get("error_message") or isinstance(body.get("errors"), list) or isinstance(body.get("error"), str):
        return "Proofpoint error: " + str(body.get("error_message") or body.get("error") or body.get("errors"))[:200]
    return None


def read_leg(legs, key, label):
    """(body, problem) for one leg that must be a readable object."""
    if key not in legs:
        return None, label + ": not returned"
    body = legs.get(key)
    problem = error_text(body)
    if problem:
        return None, label + ": " + problem
    if not body:
        return None, label + ": empty response"
    return body, None


def read_identity(legs):
    """(me, organization, problem). Refuses a partner login and a login for a different
    organization: their reads would describe an organization other than the customer's."""
    me, problem = read_leg(legs, "me", "GET /me")
    if problem:
        return None, None, problem
    org, problem = read_leg(legs, "organization", "GET /orgs/{domain}")
    if problem:
        return None, None, problem
    entity_type = str(me.get("entity_type") or "").lower()
    user_type = str(me.get("type") or "").lower()
    me_domain = str(me.get("entity_primary_domain") or "").strip().lower()
    org_domain = str(org.get("primary_domain") or "").strip().lower()
    org_type = str(org.get("type") or "organization").lower()
    # A partner administrator can reach other organizations under the partner: always refused.
    partner_admin = flag(me.get("is_partner_admin")) is True or user_type in PARTNER_USER_TYPES
    # An MSP's own Proofpoint account is a "channel" entity. Its Organization Admin (not a partner
    # admin) reading that same account is reading the customer's own organization.
    own_channel = (not partner_admin and flag(me.get("is_partner_admin")) is False
                   and entity_type == "channel" and user_type == "organization_admin"
                   and org_type == "channel" and bool(me_domain) and me_domain == org_domain)
    if partner_admin or (entity_type in PARTNER_ENTITY_TYPES and entity_type != "channel"):
        return None, None, ("the connected login is a partner administrator (" +
                            ((user_type or entity_type) if partner_admin else entity_type) +
                            "), which can reach every organization under the partner; connect with an "
                            "Organization Admin of this organization instead")
    if entity_type == "channel" and not own_channel:
        return None, None, ("the connected login is on a partner (channel) account and could not be confirmed "
                            "as an Organization Admin of " + (org_domain or "this organization") +
                            "'s own account (it needs type organization_admin, is_partner_admin false and a "
                            "matching primary domain, and the configured domain must be that same channel account); "
                            "connect with an Organization Admin of this organization")
    if entity_type != "organization" and not own_channel:
        return None, None, "GET /me did not say which organization the login belongs to"
    if not me_domain or not org_domain:
        return None, None, "the organization's primary domain was not returned"
    if me_domain != org_domain:
        return None, None, ("the connected login belongs to " + me_domain + ", not to " + org_domain +
                            "; connect with an Organization Admin of " + org_domain)
    if org_type != "organization" and not own_channel:
        return None, None, "the configured domain is a partner account (" + org_type + "), not an organization"
    return me, org, None


def org_findings(org):
    domains = [d for d in (org.get("domains") or []) if isinstance(d, dict) and d.get("name")]
    relay = [d for d in domains if flag(d.get("is_relay")) is True and flag(d.get("is_active")) is True]
    out = []
    if org.get("licensing_package"):
        out.append("Licensing package: " + str(org.get("licensing_package")))
    if as_int(org.get("user_licenses")) is not None:
        out.append("Licensed users: " + str(as_int(org.get("user_licenses"))))
    if as_int(org.get("active_users")) is not None:
        out.append("Active users: " + str(as_int(org.get("active_users"))))
    out.append("Domains: " + str(len(domains)) + " (" + str(len(relay)) + " active relay)")
    if org.get("deployment_method"):
        out.append("Deployment method: " + str(org.get("deployment_method")))
    return out


def feature_state(features, org, name, label):
    """(state, detail) for one Essentials feature flag. A feature missing from the response is
    off only when the organization's package does not include it; otherwise it was not read."""
    if name in features:
        state = flag(features.get(name))
        if state is None:
            return None, label + " (" + name + ") has an unrecognised value: " + str(features.get(name))[:40]
        return state, label + " (" + name + ") is " + ("enabled" if state else "disabled")
    package = str(org.get("licensing_package") or "").strip().lower()
    if package in PACKAGES and package not in FEATURE_PACKAGES.get(name, PACKAGES):
        return False, (label + " is not part of the organization's " + package +
                       " package, so it is not enabled")
    return None, label + " (" + name + ") was not in the features response"


def org_active(org):
    """True / False / None: is the organization active in Proofpoint Essentials."""
    return flag(org.get("is_active"))


def build_response(result, pass_reasons=None, fail_reasons=None, errors=None, summary=None,
                   recommendations=None, transform_id="", findings=None):
    errors = errors or []
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if errors else "success", "errors": errors},
            "validation": {"status": "unknown", "errors": [], "warnings": []},
            "transformation": {"status": "error" if errors else "success", "errors": errors,
                               "inputSummary": summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [],
                           "recommendations": recommendations or [], "additionalFindings": findings or []},
            "metadata": {"evaluatedAt": datetime.now(timezone.utc).isoformat(), "schemaVersion": "1.0",
                         "transformationId": transform_id, "vendor": VENDOR, "product": PRODUCT,
                         "category": CATEGORY},
        },
    }


def not_evaluated(key, transform_id, problem, summary=None):
    return build_response({key: None}, errors=[problem], summary=summary, transform_id=transform_id)


def load(input):
    """(legs, me, org, problem) for the workflow output."""
    legs = find_legs(parse(input))
    if legs is None:
        return None, None, None, "no Proofpoint Essentials workflow output in the response"
    me, org, problem = read_identity(legs)
    return legs, me, org, problem

CRITERIA_KEY = "isEmailWarningTagsEnabled"
TRANSFORM_ID = "isemailwarningtagsenabled"


def transform(input):
    try:
        legs, me, org, problem = load(input)
        if problem:
            return not_evaluated(CRITERIA_KEY, TRANSFORM_ID, problem)
        tagging, problem = read_leg(legs, "emailTagging", "GET /orgs/{domain}/email-tagging")
        if problem:
            return not_evaluated(CRITERIA_KEY, TRANSFORM_ID, problem)
        tags = tagging.get("email_warning_tags")
        if not isinstance(tags, dict):
            return not_evaluated(CRITERIA_KEY, TRANSFORM_ID, "email_warning_tags was not returned")
        enabled = flag(tags.get("is_enabled"))
        info = tags.get("info_tags") if isinstance(tags.get("info_tags"), dict) else {}
        warnings = tags.get("warning_tags") if isinstance(tags.get("warning_tags"), dict) else {}
        external = flag(info.get("external_sender"))
        on_warnings = [k for k in sorted(warnings) if flag(warnings.get(k)) is True]
        summary = {"warningTagsEnabled": enabled, "externalSenderTag": external, "warningTags": on_warnings}
        findings = org_findings(org)
        if on_warnings:
            findings.append("Warning tags on: " + ", ".join(on_warnings))
        name = str(org.get("primary_domain"))
        if enabled is False:
            return build_response({CRITERIA_KEY: False}, fail_reasons=["Email warning tags are disabled for " + name],
                                  recommendations=["Enable email warning tags with the external sender tag in Proofpoint Essentials"],
                                  summary=summary, transform_id=TRANSFORM_ID, findings=findings)
        # The live email-tagging resource does not return email_warning_tags.is_enabled; the per-tag
        # settings are the evidence then, and the external sender tag is what this check needs.
        if enabled is None and external is None:
            return not_evaluated(CRITERIA_KEY, TRANSFORM_ID, "neither email_warning_tags.is_enabled nor the external "
                                 "sender tag setting was returned", summary)
        package = str(org.get("licensing_package") or "").strip().lower()
        if enabled is None and external is True:
            if package not in PACKAGES:
                return not_evaluated(CRITERIA_KEY, TRANSFORM_ID, "email_warning_tags.is_enabled was not returned and the "
                                     "licensing package (" + (package or "none") + ") is not recognised", summary)
            if package not in FEATURE_PACKAGES["email_warning_tags"]:
                return build_response({CRITERIA_KEY: False}, fail_reasons=[
                    "Email warning tags are not part of the organization's " + package + " package, so no warning "
                    "is applied for " + name + " even though the external sender tag setting is on"],
                    recommendations=["Move to a Proofpoint Essentials package that includes email warning tags "
                                     "(Advanced Plus or Professional Plus) and turn on the external sender tag"],
                    summary=summary, transform_id=TRANSFORM_ID, findings=findings)
        if external is False:
            return build_response({CRITERIA_KEY: False}, fail_reasons=[
                ("Email warning tags are enabled for " + name + " but the external sender tag is off") if enabled
                else ("The external sender warning tag is off for " + name)],
                recommendations=["Turn on the external sender tag in Proofpoint Essentials email warning tags"],
                summary=summary, transform_id=TRANSFORM_ID, findings=findings)
        if external is None:
            return not_evaluated(CRITERIA_KEY, TRANSFORM_ID, "the external sender tag setting was not returned", summary)
        return build_response({CRITERIA_KEY: True}, pass_reasons=[
            ("Email warning tags are enabled for " + name + ", including the external sender tag") if enabled
            else ("The external sender warning tag is on for " + name + " (" + package + " package)")],
            summary=summary, transform_id=TRANSFORM_ID, findings=findings)
    except Exception as error:
        return not_evaluated(CRITERIA_KEY, TRANSFORM_ID, "transform error: " + str(error))
