"""
Transformation: isMFAEnforcedForUsers
Vendor: Microsoft Azure AD
Category: Identity / MFA

Evaluates if MFA is enforced for all users by checking that MFA methods are enabled
at the tenant level and conditional access policies require MFA for all users.

Input (merged workflow): {"authMethodsPolicy": GET /v1.0/policies/authenticationMethodsPolicy,
"conditionalAccessPolicies": GET /v1.0/identity/conditionalAccess/policies}.

Source (group-held roles): Microsoft says role-assignable group members are assigned the role indirectly
(https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept); it does not say in terms that Conditional Access
"Directory roles" (https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-users-groups) covers them,
so a group-held role is expanded only when its members were read whole, and stays not evaluated otherwise.

Not evaluated (value None, dataCollection.status "error"):
- no Microsoft MFA method is enabled but an external authentication method (for example Cisco
  Duo, @odata.type externalAuthenticationMethodConfiguration) is: the factor is enforced by that
  provider, which Entra cannot grade (J.J., 3 Oct 2026; same rule as authtypesallowed.py and
  entra_strongauth_methods.py). It is never a FAIL. Seen at one estate, where a tenant
  that requires Duo through Conditional Access read "No MFA authentication methods enabled";
- no method that targets members is enabled: nothing at all, or only Email one-time passcode with an
  empty includeTargets list, which reaches B2B guests only (J.J., 3 Oct and 5 Oct 2026). The methods
  policy then does not govern member sign-in (per-user MFA or security defaults may), so it is not
  evidence either way. Guest Email OTP still fails authTypesAllowed. Same rule as
  874a78ff/ismfaenforcedforusers.py (TX #965). While policyMigrationState is not migrationComplete the reason
  names that state instead (the legacy per-user MFA and SSPR policies still apply), the same wording as the
  migrating weak-method case; the value is None either way;
- the authentication methods policy or the Conditional Access policies were not read (error
  envelope, no authenticationMethodConfigurations array, no policy list), or input validation
  failed: a read that failed is not evidence either way.

FAIL stays only when both were read and they show no MFA: no Microsoft MFA method, no external
method and some other member-targeted method enabled (for example SMS, voice or member Email OTP), or, with no external method enabled, no enabled Conditional Access
policy requiring MFA for users. An external method (e.g. Duo) with no Conditional Access policy
requiring MFA reads not evaluated, not FAIL.

All-users scope (Entra MFA review, overstated passes, decision 18 Oct 2026): an "All users" policy counts only when it
applies to all cloud apps (includeApplications "All") and is not narrowed by platform, client app type, named
locations or a device filter -- the rule the group-scoped path already applies (group_candidate, unnarrowed).
Including all locations and excluding trusted ones is not narrowing (same as entra_ca_mfa_coverage.py). A narrowed
All-users policy is set aside with NARROWED_REASON; like a risk-only policy it reaches only some sign-ins, so with
nothing else counting the key reads False, not not-evaluated. A policy with no includeApplications list (Graph always
returns one) is set aside with APPS_UNREAD_REASON and keeps the key not evaluated, never False.

Row 36B (decision 18 Oct 2026):
- (a) MFA for all users split across several policies: when nothing whole counts and two or more All-users policies
  are set aside as narrowed or as excluding apps, with at least one of them on all cloud apps, their union may cover
  every sign-in but is not judged here, so the key reads not evaluated, never Met and never Failed. A single
  narrowed policy, policies that are all scoped to some apps (no union of app lists reaches every app), or policies
  that all leave one app without MFA (every all-apps one excludes it and no app-scoped one includes it), stay False.
- (b) An All-users policy that excludes apps (excludeApplications not empty) leaves those apps without MFA. It is set
  aside with APPS_EXCLUDED_REASON and, like a narrowed policy, reads False when nothing else counts.
- (c) Break-glass: an All-users policy may exclude at most MAX_EXCLUDED_ACCOUNTS named accounts or one group
  (MAX_EXCLUDED_GROUPS), not both. The counting policies may exclude at most one distinct group in total (a member of
  two excluded groups is outside every policy). The pass reason names what is excluded and covered by no counting
  policy. More than that keeps the policy set aside: not evaluated, as before. When the merged input carries the
  excluded group's member list read whole and it holds more than MAX_EXCLUDED_ACCOUNTS accounts, the group is not
  break-glass: the policy is set aside (GROUP_SIZE_REASON) and the members-outside rule judges it as before.
  Trusted locations are unchanged.

Entra MFA review (decision 16 Oct 2026; shipped live, no flag), two false failures fixed:
- Microsoft MFA methods are Microsoft Authenticator, FIDO2, software OATH, Temporary Access Pass, hardware OATH
  tokens and certificate-based authentication whose default mode is multi-factor
  (authenticationModeConfiguration.x509CertificateAuthenticationDefaultMode "x509CertificateMultiFactor").
  Single-factor certificate authentication is not. When the only Microsoft MFA methods are hardware OATH or
  multi-factor certificates and an external method is enabled, the external-method rule still applies unless an
  All-users policy counts, so the change never turns that Not evaluated into Failed.
- A policy whose grant requires an authentication strength counts like the built-in "mfa" grant when every allowed
  combination is multi-factor (STRENGTH_MFA_COMBINATIONS: the combinations of Microsoft's built-in "Multifactor
  authentication" strength). With no allowedCombinations list, a built-in strength id (Multifactor, Passwordless or
  Phishing-resistant MFA) or requirementsSatisfied "mfa" counts. A strength that allows a single-factor sign-in
  (STRENGTH_SINGLE_FACTOR) does not count, as before. A strength that cannot be graded (no combinations, an unknown
  id, or a combination not in either list) sets the policy aside, so the key reads not evaluated, never False.
  A policy that also carries the built-in "mfa" grant is read exactly as before.
"""

import json
from datetime import datetime

# Two independent switches (4 Oct 2026). With EXCLUDE_RISK_CONDITIONED = False and ALL_USERS_TARGET_MODE = "off" the
# output is byte-identical to the behaviour before they existed. J.J. chose (a) + (b-unevaluated) on 4 Oct 2026:
# EXCLUDE_RISK_CONDITIONED = True, ALL_USERS_TARGET_MODE = "unevaluated".
#
# EXCLUDE_RISK_CONDITIONED: a policy with a non-empty signInRiskLevels or userRiskLevels condition fires only on
#   risk (for example the Microsoft-managed "Multifactor authentication and reauthentication for risky sign-ins"
#   policy, or a user-risk password-change policy), so it does not enforce MFA for users' sign-ins. When True,
#   such policies do not count.
# ALL_USERS_TARGET_MODE: "off" (default), "unevaluated" or "not_met". When not "off", a policy counts only if
#   conditions.users.includeUsers contains "All". Group-targeted policies are set aside (their reach is not read
#   here; entra_ca_mfa_coverage.py resolves group membership for the remote-access keys). Exclusions follow the
#   repo convention of entra_ca_mfa_coverage.py (master review, 3 Oct 2026): at most MAX_EXCLUDED_ACCOUNTS user
#   accounts excluded by name in total per policy (emergency-access / break-glass) are allowed; any excluded group,
#   directory role, guests or external users, or "All" in excludeUsers sets the policy aside.
#   - "not_met": with no counting policy left, the key reads False (as before for "no policy").
#   - "unevaluated": with MFA methods enabled and no counting policy left, but at least one policy set aside for
#     its target or its exclusions (not for risk), the key reads not evaluated: MFA is required only for groups
#     (or with exclusions) whose membership is not read, so coverage of all users cannot be confirmed. It never
#     reads False on group policies alone.
# Set-aside policies are named in the fail reason (at most SET_ASIDE_SHOWN, then "and N more"; names cut to
# SET_ASIDE_NAME_CHARS) and returned as policiesSetAside.
#
# Group membership (5 Oct 2026, J.J. "get them fixed"; ported from entra_ca_mfa_coverage.py, TX #870): when the
# merged input also carries the group-membership reads, in the same shapes entra_ca_mfa_coverage.py reads
#   "workforceUsers": the enabled Member accounts (GET /v1.0/users?$select=id,accountEnabled,userType&$filter=...),
#   "caPolicyGroups": {"groupIds": [{"id": ...}, ...]}, the group ids the enabled policies name,
#   "groupMembers": one GET /v1.0/groups/{id}/transitiveMembers/microsoft.graph.user?$select=id body per group id,
#                   paired with groupIds by position,
# the policies set aside only because they target groups are judged from membership. A policy counts towards
# group coverage only when it is enabled, grants MFA (and under operator OR offers no other control), applies to
# All cloud apps, is not risk-only, is narrowed by no platform, device filter, client type or location, includes no
# directory role, and excludes no group, role, guests or "All" (at most MAX_EXCLUDED_ACCOUNTS named accounts, in
# total across the counting policies). Together (a union) they cover the workforce when every enabled Member account
# is in an included group, is an included user, or is one of those excluded named accounts: the key reads True.
# Group math can pass the key. It fails the key only on the members-outside rule below. A list not read whole (an
# error, a vendor error returned as data, @odata.nextLink still present, paginationTruncated, an @odata.count that
# disagrees, an item with no id), lists that cannot be paired with the group ids, or a group read twice, keep the key
# not evaluated with the reason and counts. With none of the three keys present the output is byte-identical to
# before.
#
# Members outside (code owner ruling, 5 Oct 2026): when membership was read whole and some enabled Member accounts
# are reached by NO enabled Conditional Access policy that requires MFA, the key reads False and the fail reason
# gives the count. "Reached" is read generously, so a False is never a guess:
#   - every enabled policy whose grant includes MFA counts, even one narrowed by apps, platform, client type,
#     location or device, or offering another control under OR (it reaches the account for some sign-ins);
#     only risk-only policies (EXCLUDE_RISK_CONDITIONED) do not count;
#   - "All" users reaches everyone; an included group must have been read whole, or nothing fails;
#   - an excluded group or directory role whose members are not read excludes nobody;
#   - a policy whose grant asks for an authentication strength (Multifactor, Passwordless, Phishing-resistant or
#     custom) reaches its included users like one that asks for the built-in "mfa" control;
#   - an MFA policy that includes a directory role reaches the role's active holders, read from "roleAssignments"
#     (GET /v1.0/roleManagement/directory/roleAssignments?$expand=principal($select=id); WI-3a, 16 Nov 2026). Without
#     that list read whole, or with a holder that is a group or an untyped id that is not a member account, the key
#     stays not evaluated: a member counted as outside may hold that role and be covered by it. F7 (30 Nov 2026): a
#     holder that is a role-assignable group stands for its members when the workflow supplies "roleGroups"
#     ({"groupIds": [...]}, the distinct groups in "roleAssignments") and "roleGroupMembers" (one GET
#     /v1.0/groups/{id}/transitiveMembers body per id, in order; the arePrivilegedAccountsCloudOnly shape) and that
#     group's list was read whole (same rule as groupMembers); otherwise it stays unresolved as before. A holder that
#     is a group of another tenant (its principalOrganizationId differs from the one every enabled-member user and
#     service principal holder shares; guests are left out, their id may be their home tenant's: a partner's likely
#     delegated-admin group) reaches no member of this tenant, whatever its member read returned; with no such holder,
#     or holders that disagree, the tenant is unknown and the group stays as above;
#   - accounts left outside only because a policy excludes them (by name, or through an excluded group read whole that
#     holds at most MAX_EXCLUDED_ACCOUNTS accounts, as in 36B c) are break-glass when there are at most
#     MAX_EXCLUDED_ACCOUNTS of them, and are not counted as outside.
#   - WI-3a (product decision 16 Nov 2026): the rule also runs when no set-aside policy is a group candidate (every
#     one is narrowed, excludes something, or includes a role), so a whole membership read always ends in a verdict
#     when some member is outside every MFA policy.
# Other evidence, read only when the merged input carries it:
#   "securityDefaults": GET /v1.0/policies/identitySecurityDefaultsEnforcementPolicy. Enabled (or not read whole):
#                       no False; the key stays not evaluated (security defaults are not graded here);
#   "perUserMfaStates": a Graph list of {"id", "perUserMfaState"} (GET /beta/users/{id}/authentication/requirements,
#                       one item per user, each carrying the user's "id"). Only "enforced" covers an account and only
#                       "disabled" leaves it outside. A member outside with any other state ("enabled" is MFA on
#                       modern sign-ins only), or with no entry, a list not read whole, or a fan-out with item errors
#                       or truncation means no False. When CA group coverage plus enforced per-user MFA covers every
#                       enabled Member, the key passes.
MFA_PER_USER_STATES = ("enforced",)
EXCLUDE_RISK_CONDITIONED = True
ALL_USERS_TARGET_MODE = "unevaluated"
RISK_REASON = "fires only on sign-in or user risk"
MAX_EXCLUDED_ACCOUNTS = 2
MAX_EXCLUDED_GROUPS = 1
SET_ASIDE_SHOWN = 5
SET_ASIDE_NAME_CHARS = 80
USER_KEYWORDS = ("all", "none", "guestsorexternalusers")
GROUP_REASON = "targets groups, not all users"
NARROWED_REASON = "applies only to some apps, platforms, client app types, locations or devices"
APPS_UNREAD_REASON = "does not say which apps it applies to"
APPS_EXCLUDED_REASON = "excludes some apps from MFA"
GROUPS_TOTAL_REASON = "excludes a group, and the counting policies exclude more than one group in total"
GROUP_SIZE_REASON = "excludes a group whose member list, read, holds more accounts than break-glass allows"
SPLIT_REASONS = (NARROWED_REASON, APPS_EXCLUDED_REASON)
MEMBERSHIP_KEYS = ("workforceUsers", "caPolicyGroups", "groupMembers")

# Authentication strengths (Entra MFA review, see the header). Combinations are compared lower-cased, with the parts of a
# multi-part combination sorted, so "password,softwareOath" and "softwareOath, password" match.
STRENGTH_BUILTIN_MFA_IDS = ("00000000-0000-0000-0000-000000000002", "00000000-0000-0000-0000-000000000003",
                            "00000000-0000-0000-0000-000000000004")
STRENGTH_MFA_COMBINATIONS = (
    "windowshelloforbusiness", "fido2", "x509certificatemultifactor", "devicebasedpush", "temporaryaccesspassonetime",
    "temporaryaccesspassmultiuse", "microsoftauthenticatorpush,password", "password,softwareoath",
    "hardwareoath,password", "password,sms", "password,voice", "federatedmultifactor",
    "federatedsinglefactor,microsoftauthenticatorpush", "federatedsinglefactor,softwareoath",
    "federatedsinglefactor,hardwareoath", "federatedsinglefactor,sms", "federatedsinglefactor,voice",
)
STRENGTH_SINGLE_FACTOR = ("password", "sms", "voice", "email", "x509certificatesinglefactor", "federatedsinglefactor",
                          "qrcodepin")
STRENGTH_UNKNOWN_REASON = "requires an authentication strength that cannot be graded"
# Microsoft MFA methods added on 16 Oct 2026 (row 36); certificate-based authentication counts only in multi-factor mode.
ADDED_MFA_METHOD_TYPES = ("hardwareoath",)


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
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {
                "status": "error" if (api_errors or []) else "success",
                "errors": api_errors or []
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
                "transformationId": "isMFAEnforcedForUsers",
                "vendor": "Microsoft",
                "category": "Identity"
            }
        }
    }


def is_external_method(method):
    """An Entra external authentication method (EAM), for example Cisco Duo."""
    return "externalauthenticationmethodconfiguration" in str(method.get('@odata.type') or '').lower()


def not_evaluated(criteriaKey, reason, validation, input_summary=None, extra=None, findings=None):
    result = {criteriaKey: None}
    if extra:
        result.update(extra)
    return create_response(
        result=result,
        validation=validation,
        input_summary=input_summary,
        additional_findings=findings,
        api_errors=[reason]
    )


def short_name(value):
    name = str(value)
    return name if len(name) <= SET_ASIDE_NAME_CHARS else name[:SET_ASIDE_NAME_CHARS - 3] + "..."


def risk_conditioned(conditions):
    for key in ("signInRiskLevels", "userRiskLevels"):
        levels = conditions.get(key)
        if isinstance(levels, list) and len(levels) > 0:
            return True
    return False


def all_users_exclusions(users, break_glass_group=False):
    """What an "All users" policy excludes beyond at most MAX_EXCLUDED_ACCOUNTS named accounts; '' when nothing.
    With break_glass_group (the All-users path, row 36B (c)), one excluded group with no named account is allowed
    too."""
    found = []
    excluded = users.get("excludeUsers")
    if excluded is not None and not isinstance(excluded, list):
        return "users in a list that cannot be read"
    raw = [str(v).strip().lower() for v in (excluded or [])]
    if "all" in raw:
        found.append("all users")
    if "guestsorexternalusers" in raw or users.get("excludeGuestsOrExternalUsers"):
        found.append("guests or external users")
    named = [v for v in raw if v and v not in USER_KEYWORDS]
    groups = users.get("excludeGroups")
    if groups:
        if not break_glass_group or not isinstance(groups, list) or len(object_ids(groups)) > MAX_EXCLUDED_GROUPS:
            found.append("a group" if not break_glass_group else f"more than {MAX_EXCLUDED_GROUPS} group")
        elif named:
            found.append("a group and named user accounts (break-glass is at most "
                         f"{MAX_EXCLUDED_ACCOUNTS} accounts or {MAX_EXCLUDED_GROUPS} group)")
    if users.get("excludeRoles"):
        found.append("a directory role")
    if len(named) > MAX_EXCLUDED_ACCOUNTS:
        found.append(f"{len(named)} user accounts (more than {MAX_EXCLUDED_ACCOUNTS})")
    return ", ".join(found)


def set_aside_reason(conditions, users, targets_all):
    if EXCLUDE_RISK_CONDITIONED and risk_conditioned(conditions):
        return RISK_REASON
    if ALL_USERS_TARGET_MODE in ("unevaluated", "not_met"):
        if not targets_all:
            return GROUP_REASON
        excluded = all_users_exclusions(users, break_glass_group=True)
        if excluded:
            return "excludes " + excluded
        if not isinstance(as_dict(conditions.get("applications")).get("includeApplications"), list):
            return APPS_UNREAD_REASON
        if not all_apps(conditions) or not unnarrowed(conditions):
            return NARROWED_REASON
        if present(as_dict(conditions.get("applications")).get("excludeApplications")):
            return APPS_EXCLUDED_REASON
    return ""


def all_apps(conditions):
    return "all" in lowered(as_dict(conditions.get("applications")).get("includeApplications"))


def set_aside_text(entries):
    shown = ['"' + name + '" (' + why + ")" for name, why in entries[:SET_ASIDE_SHOWN]]
    more = len(entries) - SET_ASIDE_SHOWN
    return "policies set aside: " + ", ".join(shown) + (f" and {more} more" if more > 0 else "")


def as_dict(value):
    return value if isinstance(value, dict) else {}


def as_list(value):
    return value if isinstance(value, list) else []


def lowered(values):
    return [str(v).strip().lower() for v in as_list(values)]


def present(value):
    """True when a condition value says something: not None or False, and not an empty list, dict or string."""
    if value is None or value is False:
        return False
    if isinstance(value, (list, dict, str)):
        return len(value) > 0
    return True


def combination_key(value):
    parts = [part.strip().lower() for part in str(value).split(",") if part.strip()]
    return ",".join(sorted(parts))


def strength_grade(grant):
    """'' (no authentication strength), 'mfa' (every allowed combination is multi-factor), 'weak' (a single-factor
    sign-in satisfies it) or 'unknown' (cannot be graded). See the header."""
    strength = grant.get("authenticationStrength") if isinstance(grant, dict) else None
    if not strength:
        return ""
    if not isinstance(strength, dict):
        return "unknown"
    combos = strength.get("allowedCombinations")
    if isinstance(combos, list) and combos:
        keys = [combination_key(c) for c in combos]
        if any(k in STRENGTH_SINGLE_FACTOR for k in keys):
            return "weak"
        if all(k in STRENGTH_MFA_COMBINATIONS for k in keys):
            return "mfa"
        return "unknown"
    satisfied = str(strength.get("requirementsSatisfied") or "").strip().lower()
    if satisfied == "mfa":
        return "mfa"
    if satisfied == "none":
        return "weak"
    if combos is None and str(strength.get("id") or "").strip().lower() in STRENGTH_BUILTIN_MFA_IDS:
        return "mfa"
    return "unknown"


def cba_multifactor(method):
    mode = as_dict(method.get("authenticationModeConfiguration")).get("x509CertificateAuthenticationDefaultMode")
    return str(mode or "").strip().lower() == "x509certificatemultifactor"


def mfa_only_grant(policy):
    """'mfa' (or an MFA-only authentication strength) is required: under operator OR no other control could satisfy
    the policy instead."""
    grant = as_dict(policy.get("grantControls"))
    controls = lowered(grant.get("builtInControls"))
    if "mfa" not in controls and strength_grade(grant) != "mfa":
        return False
    others = [c for c in controls if c != "mfa"] + lowered(grant.get("customAuthenticationFactors")) \
        + lowered(grant.get("termsOfUse"))
    if str(grant.get("operator") or "").upper() == "OR" and others:
        return False
    return True


def unnarrowed(conditions):
    """No device filter, platform scope, client-type narrowing or location scope (entra_ca_mfa_coverage.py)."""
    device_filter = as_dict(as_dict(conditions.get("devices")).get("deviceFilter"))
    if str(device_filter.get("rule") or "").strip():
        return False
    platforms = as_dict(conditions.get("platforms"))
    included_platforms = lowered(platforms.get("includePlatforms"))
    if (included_platforms and "all" not in included_platforms) or present(platforms.get("excludePlatforms")):
        return False
    apps = lowered(conditions.get("clientAppTypes"))
    if apps and "all" not in apps and not ("browser" in apps and "mobileappsanddesktopclients" in apps):
        return False
    locations = conditions.get("locations")
    if isinstance(locations, dict):
        include = lowered(locations.get("includeLocations"))
        if include and "all" not in include:
            return False
    return True


def group_candidate(policy, conditions, users):
    """A group-targeted MFA policy whose reach the membership read can decide (see the header)."""
    if all_users_exclusions(users) or present(users.get("includeRoles")):
        return False
    if not as_list(users.get("includeGroups")):
        return False
    if not all_apps(conditions):
        return False
    if risk_conditioned(conditions) or not mfa_only_grant(policy):
        return False
    return unnarrowed(conditions)


def unpaged(page):
    next_link = page.get("@odata.nextLink")
    return not (isinstance(next_link, str) and next_link.strip() not in ("", "None", "null"))


def declared_count(value):
    """An @odata.count as an int; None when absent; -1 when present but unreadable (never matches a list)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return -1
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    return -1


def list_pages(body):
    """The pages of a Graph list read whole; None when absent, an error, a vendor error returned as data, still paged,
    truncated, missing a value array, or with an @odata.count that disagrees with the items."""
    pages = body if isinstance(body, list) else [body]
    if not pages:
        return None
    count = 0
    for page in pages:
        if not isinstance(page, dict) or "error" in page or "vendorErrorAsResponse" in page:
            return None
        if page.get("paginationTruncated") is True or not unpaged(page):
            return None
        if not isinstance(page.get("value"), list):
            return None
        count = count + len(page["value"])
    declared = declared_count(pages[0].get("@odata.count"))
    if declared is not None and declared != count:
        return None
    return pages


def read_ids(body):
    """Lower-case ids from a Graph list read whole; None when it was not, or an item carries no id."""
    pages = list_pages(body)
    if pages is None:
        return None
    ids = set()
    for page in pages:
        for item in page["value"]:
            if not isinstance(item, dict) or not str(item.get("id") or "").strip():
                return None
            ids.add(str(item["id"]).strip().lower())
    return ids


def read_workforce(body):
    """Lower-case ids of the enabled Member accounts, read whole; None otherwise. Disabled or guest items are left
    out whatever the filter did. A disabled item need not carry a userType (Graph returns null for some legacy
    accounts); an enabled item that does not say its userType, or any item that does not say accountEnabled, is not
    read."""
    pages = list_pages(body)
    if pages is None:
        return None
    ids = set()
    for page in pages:
        for item in page["value"]:
            if not isinstance(item, dict) or not str(item.get("id") or "").strip():
                return None
            enabled = item.get("accountEnabled")
            if not isinstance(enabled, bool):
                return None
            if not enabled:
                continue  # a disabled account is outside the workforce whatever its userType (Graph returns null for some)
            kind = item.get("userType")
            if not isinstance(kind, str):
                return None
            if kind.strip().lower() == "member":
                ids.add(str(item["id"]).strip().lower())
    return ids


def refused_403(body):
    """True when a member read came back as Graph's 403 Authorization_RequestDenied (returned as data)."""
    holder = as_dict(as_dict(body).get("vendorErrorAsResponse"))
    return str(holder.get("status") or "") == "403"


def fanout_partial(data, key):
    """True when the iterate step that wrote `key` reports item errors or truncation. iterateStats is per output key;
    an IS build without it gives only the workflow-wide markers, which are then read for every key."""
    stats = data.get("iterateStats")
    mine = stats.get(key) if isinstance(stats, dict) else None
    if isinstance(mine, dict):
        return bool(mine.get("itemErrors")) or mine.get("iterateTruncated") is True
    # No per-key entry (an IS build without iterateStats, or one that recorded only some keys) is read as unknown,
    # not clean: the workflow-wide markers decide.
    return bool(data.get("itemErrors")) or data.get("iterateTruncated") is True


def read_memberships(data, ids_key="caPolicyGroups", bodies_key="groupMembers"):
    """({lower-case group id: member ids, or None when that list was not read whole}, refused count). Lists that
    cannot be paired with the group ids, or a fan-out that reports item errors or truncation, pair nothing."""
    ids = as_dict(data.get(ids_key)).get("groupIds")
    bodies = data.get(bodies_key)
    out = {}
    refused = 0
    if not isinstance(ids, list) or not isinstance(bodies, list) or len(ids) != len(bodies):
        return out, refused
    if fanout_partial(data, bodies_key):
        return out, refused
    seen = set()
    for index in range(len(ids)):
        entry = ids[index]
        gid = str((entry.get("id") if isinstance(entry, dict) else entry) or "").strip().lower()
        if not gid:
            continue
        if gid in seen:
            out[gid] = None
            continue
        seen.add(gid)
        if refused_403(bodies[index]):
            refused = refused + 1
        out[gid] = read_ids(bodies[index])
    return out, refused


def object_ids(values):
    out = set()
    for value in as_list(values):
        text = str(value or "").strip().lower()
        if text and text not in USER_KEYWORDS:
            out.add(text)
    return out


def group_coverage(data, candidates):
    """Whether the candidate policies together reach every enabled Member account. Returns a dict of counts
    (no user ids or names). coversAll is True only on a whole read with nobody left outside."""
    workforce = read_workforce(data.get("workforceUsers"))
    memberships, refused = read_memberships(data)
    covered = set()
    exempt = set()
    unread = set()
    used = set()
    contributing = []
    for name, users in candidates:
        reached = object_ids(users.get("includeUsers"))
        for gid in sorted(object_ids(users.get("includeGroups"))):
            members = memberships.get(gid)
            if members is None:
                unread.add(gid)
            else:
                reached = reached | members
                used.add(gid)
        if not reached:
            continue
        excluded = object_ids(users.get("excludeUsers"))
        covered = covered | (reached - excluded)
        exempt = exempt | excluded
        contributing.append(name)
    out = {"policies": contributing, "memberListRead": workforce is not None, "groupsRead": len(used),
           "groupsUnread": len(unread), "groupReadsRefused": refused, "membersTotal": None, "membersCovered": None,
           "excludedCount": None, "uncoveredCount": None, "excludedAccountsTotal": len(exempt), "coversAll": False}
    if workforce is None:
        return out
    inside = workforce & covered
    excluded_members = (workforce & exempt) - inside
    outside = workforce - inside - excluded_members
    out["membersTotal"] = len(workforce)
    out["membersCovered"] = len(inside)
    out["excludedCount"] = len(excluded_members)
    out["uncoveredCount"] = len(outside)
    out["coversAll"] = (bool(workforce) and not outside and bool(contributing)
                        and len(exempt) <= MAX_EXCLUDED_ACCOUNTS)
    return out


def defaults_block(data):
    """A reason the members-outside rule may not fail the key because of security defaults; '' when it may."""
    if "securityDefaults" not in data:
        return ""
    defaults = data.get("securityDefaults")
    enabled = as_dict(defaults).get("isEnabled")
    if isinstance(enabled, str) and enabled.strip().lower() in ("true", "false"):
        enabled = enabled.strip().lower() == "true"
    if not isinstance(enabled, bool) or "error" in as_dict(defaults) or "vendorErrorAsResponse" in as_dict(defaults):
        return "the security defaults policy was not read whole"
    if enabled:
        return "security defaults are enabled, and they are not graded here"
    return ""


def per_user_mfa(data):
    """(lower-case ids with per-user MFA enforced, lower-case ids whose state is decided ("enforced" or "disabled";
    not "enabled"), '' or a reason the list cannot be used). An absent key gives (set(), None, '')."""
    if "perUserMfaStates" not in data:
        return set(), None, ""
    if fanout_partial(data, "perUserMfaStates"):  # its own fan-out only: another step's item errors are not its
        return set(), set(), "the per-user MFA read reported item errors or was truncated"
    pages = list_pages(data.get("perUserMfaStates"))
    if pages is None:
        return set(), set(), "the per-user MFA list was not read whole"
    ids = set()
    seen = set()
    for page in pages:
        for item in page["value"]:
            uid = str(as_dict(item).get("id") or "").strip().lower()
            if not uid:
                return set(), set(), "the per-user MFA list was not read whole"
            state = str(as_dict(item).get("perUserMfaState") or "").strip().lower()
            if state in MFA_PER_USER_STATES:
                ids.add(uid)
            elif state == "disabled":
                seen.add(uid)  # any other state ("enabled", missing, unknown) stays out of seen and blocks the False
    return ids, seen | ids, ""


ALL_CLIENT_TYPES = set(["browser", "mobileappsanddesktopclients", "exchangeactivesync", "other"])


READ_CONDITIONS = ("users", "applications", "clientAppTypes", "locations", "platforms", "signInRiskLevels",
                   "userRiskLevels", "servicePrincipalRiskLevels")


def has_value(value):
    """True when some leaf inside value is set (Graph returns unset conditions as null or as objects of empty lists)."""
    if isinstance(value, dict):
        return any([has_value(v) for k, v in value.items() if not str(k).startswith("@")])
    if isinstance(value, list):
        return any([has_value(v) for v in value])
    return value is not None and str(value).strip().lower() not in ("", "none", "null")


def location_exclusion_unread(conditions):
    """True when a policy excludes a location but AllTrusted: named locations are not read, so users may be free there."""
    exc = [e for e in lowered(as_dict(conditions.get("locations")).get("excludeLocations")) if e != "none"]
    return bool(exc) and exc != ["alltrusted"]


def full_block_reach(policy):
    """True when a block policy stops every sign-in it targets; None when it would but for an excluded location other
    than AllTrusted (not read); else False. Fail closed: all apps, client types and platforms, no named-location
    include, no risk-only firing, no other condition with a value. Same rule as full_block in
    areserviceaccountsinteractivesigninblocked.py and entra_ca_mfa_coverage.py (test_mfa_members_outside_parity.py)."""
    conditions = as_dict(policy.get("conditions"))
    if "block" not in lowered(as_dict(policy.get("grantControls")).get("builtInControls")) or risk_only(conditions):
        return False
    apps, plat = as_dict(conditions.get("applications")), as_dict(conditions.get("platforms"))
    client = set(lowered(conditions.get("clientAppTypes")))
    where = lowered(as_dict(conditions.get("locations")).get("includeLocations"))
    system = lowered(plat.get("includePlatforms"))
    if ("all" not in lowered(apps.get("includeApplications")) or has_value(apps.get("excludeApplications"))
            or has_value(apps.get("applicationFilter")) or has_value(plat.get("excludePlatforms"))
            or (client and "all" not in client and not ALL_CLIENT_TYPES.issubset(client))
            or (where and "all" not in where) or (system and "all" not in system)
            or any([has_value(v) for k, v in conditions.items()
                     if k not in READ_CONDITIONS and not str(k).startswith("@")])):
        return False
    return None if location_exclusion_unread(conditions) else True


def asks_mfa(policy):
    """The grant asks for MFA: the built-in "mfa" control or any authentication strength (generous: whatever else it
    offers under OR; counting a policy only removes members from "outside")."""
    grant = as_dict(policy.get("grantControls"))
    if "mfa" in lowered(grant.get("builtInControls")):
        return True
    strength = grant.get("authenticationStrength")
    return isinstance(strength, dict) and bool(strength)


ALL_RISK_LEVELS = set(["high", "medium", "low", "none"])


def risk_only(conditions):
    """True when the policy fires only for some risk levels (all four levels, 'none' included, is no narrowing).
    Same rule as entra_ca_mfa_coverage.py, for the members-outside rule only."""
    for risk in ("signInRiskLevels", "userRiskLevels", "servicePrincipalRiskLevels"):
        levels = set(lowered(conditions.get(risk)))
        if levels and not ALL_RISK_LEVELS.issubset(levels):
            return True
    return False


def odata_kind(obj):
    """'user', 'serviceprincipal', 'group' or '' from an @odata.type annotation."""
    text = str(as_dict(obj).get("@odata.type") or "").lower()
    for kind in ("serviceprincipal", "group", "user"):
        if text.endswith("." + kind) or text == kind:
            return kind
    return ""


def org_id(item):
    """principalOrganizationId of a role assignment (or of its expanded principal), lower-case; '' when absent."""
    value = item.get("principalOrganizationId") or as_dict(item.get("principal")).get("principalOrganizationId")
    return value.strip().lower() if isinstance(value, str) else ""


def role_holders(body, role_ids, workforce, role_groups=None, partner=None):
    """Lower-case ids of the enabled Member accounts that actively hold one of role_ids (roleAssignments). A holder
    that is a role-assignable group whose transitive member list was read whole (role_groups: {group id: member ids,
    or None}, from roleGroups/roleGroupMembers) stands for its members. None when the list was not read whole, or a
    holder of one of these roles is any other group or an untyped id that is not a member account. A group from another
    tenant (principalOrganizationId differs from the one all member-user and service-principal holders share) reaches none of them, and its id goes
    in partner. Same rule as entra_ca_mfa_coverage.py."""
    role_groups = role_groups if isinstance(role_groups, dict) else {}
    for attempt in range(3):
        if isinstance(body, dict) and "value" not in body:
            nested = None
            for key in ("apiResponse", "rawResponse", "response", "result"):
                if isinstance(body.get(key), (dict, list)):
                    nested = body[key]
                    break
            if nested is None:
                break
            body = nested
    pages = list_pages(body)
    if pages is None:
        return None
    out = set()
    # The tenant is the one organization every holder that cannot be foreign belongs to: an enabled Member user (a B2B
    # guest's id may be its home tenant's) or a service principal; unknown (no partner rule) unless they all agree.
    tenants = {org_id(item) for page in pages for item in page["value"] if isinstance(item, dict)
               and (odata_kind(item.get("principal")) == "serviceprincipal"
                    or (odata_kind(item.get("principal")) == "user"
                        and str(item.get("principalId") or as_dict(item.get("principal")).get("id") or "").strip().lower()
                        in workforce))}
    tenant = tenants.pop() if len(tenants) == 1 else ""
    for page in pages:
        for item in page["value"]:
            if not isinstance(item, dict):
                return None
            rid = str(item.get("roleDefinitionId") or item.get("roleTemplateId") or "").strip().lower()
            if rid not in role_ids:
                continue
            principal = as_dict(item.get("principal"))
            pid = str(item.get("principalId") or principal.get("id") or "").strip().lower()
            if not pid:
                return None
            kind = odata_kind(principal)
            if pid in workforce:
                out.add(pid)
            elif kind == "group" and tenant and org_id(item) not in ("", tenant):
                # A partner tenant's group (delegated admin): its members are partner accounts, never this tenant's
                # members, so it reaches none of them whatever its member read returned.
                if partner is not None:
                    partner.add(pid)
            elif role_groups.get(pid) is not None:
                out = out | (role_groups[pid] & workforce)
            elif kind not in ("user", "serviceprincipal"):
                return None
    return out


def members_outside(data, policies):
    """({'outside': ids, 'membersTotal': n}, '') for the enabled Member accounts that no enabled MFA-granting policy
    reaches (generous reach, see the header), or (None, reason) when that cannot be decided."""
    workforce = read_workforce(data.get("workforceUsers"))
    if not workforce:
        return None, "the enabled member account list was not read whole"
    memberships, refused = read_memberships(data)
    if refused:
        return None, "a group member read was refused"
    role_groups, _ = read_memberships(data, "roleGroups", "roleGroupMembers")
    partner = set()  # role-holding groups of another tenant (delegated admin)
    reached = set()
    named_excluded = set()
    maybe_reached = set()  # reached only by a block that excludes a named location (not read)
    for policy in policies:
        if not isinstance(policy, dict) or policy.get("state") != "enabled":
            continue
        kind = True if asks_mfa(policy) else full_block_reach(policy)
        if kind is False:
            continue
        conditions = as_dict(policy.get("conditions"))
        if risk_only(conditions):
            continue
        users = as_dict(conditions.get("users"))
        include = lowered(users.get("includeUsers"))
        reach = set(workforce) if "all" in include else (object_ids(users.get("includeUsers")) & workforce)
        roles = object_ids(users.get("includeRoles"))
        if roles:
            role_body = data.get("roleAssignments")
            if "paginationStats" in data and as_dict(as_dict(data.get("paginationStats")).get("roleAssignments")).get(
                    "paginationTruncated") is not False:
                role_body = None  # the workflow cut the role list off at its page limit (reportPagination)
            holders = role_holders(role_body, roles, workforce, role_groups, partner)
            if holders is None:
                return None, ("an MFA policy includes a directory role whose holders were not read whole (role "
                              "assignments not read, or the role is held by a group whose members were not read "
                              "whole), so members counted as outside may hold that role and be covered")
            reach = reach | holders
        for gid in object_ids(users.get("includeGroups")):
            members = memberships.get(gid)
            if members is None:
                return None, "the member list of an included group was not read whole"
            reach = reach | (members & workforce)
        if not reach:
            continue
        excluded = object_ids(users.get("excludeUsers"))
        for gid in object_ids(users.get("excludeGroups")):
            members = memberships.get(gid)
            if members is None:
                continue
            reach = reach - members
            if len(members) <= MAX_EXCLUDED_ACCOUNTS:
                excluded = excluded | members  # a break-glass group (36B c); a larger group's members stay outside
        named_excluded = named_excluded | excluded  # a named exclusion is named whatever the location condition says
        if kind is None:
            maybe_reached = maybe_reached | (reach - excluded)
            continue
        reached = reached | (reach - excluded)
    def glass(out):
        bg = out & named_excluded
        return out - bg if len(bg) <= MAX_EXCLUDED_ACCOUNTS else out

    # Credit break-glass where every maybe block holds: that set is a subset of the other world's, so FAIL on it is a safe lower bound.
    sure = glass(workforce - reached - maybe_reached)
    if sure:
        return {"outside": sure, "membersTotal": len(workforce), "partnerRoleGroups": len(partner)}, ""
    if glass(workforce - reached):
        return None, "a block policy excludes a named location that was not read, so whether it blocks its members is not known"
    return {"outside": set(), "membersTotal": len(workforce)}, ""


def candidate_reach(data, candidates):
    """Lower-case ids the counting group-scoped policies include (included groups or users); None when an included
    group's member list was not read whole."""
    memberships, _ = read_memberships(data)
    covered = set()
    for _, users in candidates:
        reach = object_ids(users.get("includeUsers"))
        for gid in object_ids(users.get("includeGroups")):
            members = memberships.get(gid)
            if members is None:
                return None
            reach = reach | members
        covered = covered | reach
    return covered


def coverage_detail(coverage, undecided=""):
    """Why the membership read did not show every enabled Member account covered."""
    notes = []
    if coverage["groupReadsRefused"]:
        notes.append(f"Microsoft Graph refused {coverage['groupReadsRefused']} group member read(s) (403): grant the "
                     "app GroupMember.Read.All (or Group.Read.All / Directory.Read.All) and admin consent")
    elif coverage["groupsUnread"]:
        notes.append(f"the member list of {coverage['groupsUnread']} included group(s) was not read whole")
    if not coverage["memberListRead"]:
        notes.append("the enabled member account list was not read whole (User.Read.All)")
    elif not coverage["membersTotal"]:
        notes.append("no enabled member accounts were read")
    elif coverage["uncoveredCount"]:
        notes.append(f"{coverage['uncoveredCount']} of {coverage['membersTotal']} enabled members are outside the "
                     "included groups that could be read, but "
                     + (undecided or "each is reached by another MFA policy that is narrowed or offers another control")
                     + ": add them to a group the policy includes, or attest")
    if coverage["excludedAccountsTotal"] > MAX_EXCLUDED_ACCOUNTS:
        notes.append(f"the policies exclude {coverage['excludedAccountsTotal']} named accounts in total (more than "
                     f"{MAX_EXCLUDED_ACCOUNTS} emergency-access accounts)")
    if not coverage["policies"] and not notes:
        notes.append("no included group yielded a member list")
    return "; ".join(notes) or "coverage of all users cannot be confirmed"


# #101: findings name the affected accounts (same shape as legacyauthblocked.py). The first reason names
# at most MAX_NAMED, then "and N more"; inputSummary.affectedAccounts carries at most MAX_AFFECTED, with
# the full count in affectedAccountCount. The verdict never reads them.
MAX_NAMED = 20
MAX_AFFECTED = 50


def name_list(items):
    """At most MAX_NAMED identifiers, then 'and N more'."""
    shown = ", ".join(items[:MAX_NAMED])
    if len(items) > MAX_NAMED:
        shown = shown + " and " + str(len(items) - MAX_NAMED) + " more"
    return shown


def affected_line(scope, affected, total, what):
    """One line naming the tool and its scope: 'Microsoft Entra ID (<scope>): N of M <what>: a, b and K more'."""
    return "Microsoft Entra ID (%s): %d of %d %s: %s" % (scope, len(affected), total, what, name_list(affected))


def with_affected(summary, affected):
    summary["affectedAccounts"] = affected[:MAX_AFFECTED]
    summary["affectedAccountCount"] = len(affected)
    return summary


EXCLUDE_FIELDS = [('excludeUsers', 'user'), ('excludeGroups', 'group'), ('excludeRoles', 'role')]
INCLUDE_FIELDS = [('includeUsers', 'user'), ('includeGroups', 'group'), ('includeRoles', 'role')]
# Graph keywords, not principals.
SPECIAL_PRINCIPALS = {'user:All', 'user:all', 'user:None', 'user:GuestsOrExternalUsers', 'group:All', 'role:All'}


def principals(users, fields):
    found = []
    for field, kind in fields:
        values = users.get(field) if isinstance(users, dict) else None
        if not isinstance(values, list):
            continue
        for value in values:
            if isinstance(value, str) and value.strip():
                found.append(kind + ":" + value.strip()[:64])
    return found


def mfa_coverage(user_conditions):
    """Per-principal coverage across the MFA-for-users policies (same rule as legacyauthblocked.py): a
    principal is covered when at least one policy includes it (directly or through All users) and that same
    policy does not exclude it. Returns (uncovered principals, principals named, include scope or None when a
    policy targets all users). Group and role membership is not expanded."""
    all_users = False
    scope = []
    rules = []
    candidates = []
    for users in user_conditions:
        excluded = set(principals(users, EXCLUDE_FIELDS))
        included = principals(users, INCLUDE_FIELDS)
        includes_all = "user:All" in included or "user:all" in included
        if includes_all:
            all_users = True
        rules.append((includes_all, set(included), excluded))
        for x in included:
            if x not in scope:
                scope.append(x)
        for x in list(excluded) + included:
            if x not in SPECIAL_PRINCIPALS and x not in candidates:
                candidates.append(x)
    uncovered = sorted(
        x for x in candidates
        if not any((includes_all or x in included) and x not in excluded
                   for includes_all, included, excluded in rules)
    )
    return uncovered, len(candidates), (None if all_users else sorted(scope))


def partner_note(count):
    """The fail-reason note for role-holding groups of another tenant set aside; '' when there are none."""
    if not count:
        return ""
    return (f"; {count} role-holding group{' belongs' if count == 1 else 's belong'} to another tenant (delegated "
            f"admin) and cover{'s' if count == 1 else ''} none of this tenant's members")


def members_outside_verdict(criteriaKey, data, policies, candidates, coverage, enabled_methods, validation,
                            input_summary, details):
    """The members-outside rule (header). A response, or None to keep the not-evaluated path."""
    if coverage["groupReadsRefused"] or coverage["groupsUnread"] or not coverage["memberListRead"]:
        return None
    ca = data.get("conditionalAccessPolicies")
    if not isinstance(ca, dict) or list_pages(ca) is None:  # a bare array cannot show it was read whole
        details["membersOutsideUndecided"] = "the Conditional Access policy list was not read whole"
        return None
    found, why = members_outside(data, policies)
    if found is None:
        details["membersOutsideUndecided"] = why
        return None
    per_user, per_user_seen, per_user_why = per_user_mfa(data)
    if not per_user_why and per_user_seen is not None and found["outside"] - per_user_seen:
        per_user_why = ("the per-user MFA list does not show every member outside as enforced or disabled (missing, "
                        "or \"enabled\": MFA on modern sign-ins only)")
    outside = found["outside"] - per_user
    total = found["membersTotal"]
    workforce = read_workforce(data.get("workforceUsers")) or set()
    if per_user and not per_user_why:
        covered = candidate_reach(data, candidates)
        exempt = set()
        for _, users in candidates:
            exempt = exempt | object_ids(users.get("excludeUsers"))
        if covered is not None and len(exempt) <= MAX_EXCLUDED_ACCOUNTS and workforce <= (covered | per_user | exempt):
            details["groupCoverage"] = coverage
            details["perUserMfaCovered"] = len((workforce - covered - exempt) & per_user)
            input_summary["membersTotal"] = total
            result = {criteriaKey: True}
            result.update(details)
            return create_response(
                result=result, validation=validation,
                pass_reasons=[f"MFA methods enabled: {', '.join(enabled_methods)}",
                              f"MFA enforced for all {total} enabled member accounts: "
                              + (f"per-user MFA covers all {details['perUserMfaCovered']} (no group-scoped Conditional "
                                 "Access policy counts)" if not candidates else
                                 f"group-scoped Conditional Access policies cover {total - details['perUserMfaCovered']} "
                                 f"of them and per-user MFA covers the other {details['perUserMfaCovered']}")
                              + " (group membership and per-user MFA read)"],
                input_summary=input_summary)
    if not outside:
        return None
    blocked = defaults_block(data) or per_user_why
    details["membersOutsideCount"] = len(outside)
    if blocked:
        details["membersOutsideUndecided"] = blocked
        return None
    input_summary["membersTotal"] = total
    input_summary["membersWithoutMfaPolicy"] = len(outside)
    if found.get("partnerRoleGroups"):
        details["partnerRoleGroups"] = found["partnerRoleGroups"]
    result = {criteriaKey: False}
    result.update(details)
    word = "account is" if len(outside) == 1 else "accounts are"
    return create_response(
        result=result, validation=validation,
        pass_reasons=[f"MFA methods enabled: {', '.join(enabled_methods)}"],
        fail_reasons=[f"{len(outside)} of {total} enabled member {word} not covered by any enabled Conditional Access "
                      "policy that requires MFA or blocks sign-in: they are in none of the groups or user lists those "
                      "policies include (group membership read), so MFA is not enforced for them"
                      + ("" if per_user_seen is not None else " (per-user MFA was not read: it may apply to them)")
                      + partner_note(found.get("partnerRoleGroups"))],
        recommendations=["Add these members to a group an MFA policy includes, remove the exclusion, or block them "
                         "from sign-in"],
        input_summary=input_summary)


def migration_pending(policy):
    """The policy's policyMigrationState (cut to 40 characters) when it is anything but migrationComplete, else "".

    Until the migration to the authentication methods policy is complete, the legacy per-user MFA and SSPR
    policies still decide which methods members can use and cannot be read here. A policy with no state reads
    as before."""
    state = str(policy.get('policyMigrationState') or '').strip() if isinstance(policy, dict) else ''
    if state and state.lower() != 'migrationcomplete':
        return state[:40]
    return ''


def migration_reason(state, what):
    return ("The authentication methods policy lists no " + what + " (policyMigrationState: " + state + "): the legacy "
            "per-user MFA and SSPR policies still apply and cannot be read here, so the policy alone does not "
            "show that MFA is unavailable")


def transform(input):
    criteriaKey = "isMFAEnforcedForUsers"

    try:
        if isinstance(input, str):
            input = json.loads(input)
        elif isinstance(input, bytes):
            input = json.loads(input.decode("utf-8"))

        data, validation = extract_input(input)

        if validation.get("status") == "failed":
            return not_evaluated(criteriaKey, "Input validation failed: the MFA evidence was not read", validation)

        if not isinstance(data, dict) or not data:
            return not_evaluated(
                criteriaKey,
                "Microsoft Graph returned no MFA evidence (authentication methods policy and Conditional Access policies)",
                validation)

        if 'error' in data:
            error_info = data.get('error')
            code = error_info.get('code', 'unknown') if isinstance(error_info, dict) else 'unknown'
            return not_evaluated(criteriaKey, f"Microsoft Graph API error: {str(code)[:80]}", validation)

        pass_reasons = []
        fail_reasons = []
        recommendations = []

        # 1. Check authentication methods policy — are MFA methods enabled at the tenant level?
        # Graph returns a configuration object for every method it knows, enabled or not, so a
        # missing or empty array means the policy was not read (not that no method is enabled).
        auth_methods = data.get('authMethodsPolicy')
        method_configs = auth_methods.get('authenticationMethodConfigurations') if isinstance(auth_methods, dict) else None
        if not isinstance(method_configs, list) or not method_configs:
            return not_evaluated(
                criteriaKey,
                "The authentication methods policy was not read (no authenticationMethodConfigurations array), "
                "so the absence of an MFA method is not evidence that none is enabled",
                validation)

        ca_data = data.get('conditionalAccessPolicies')
        if isinstance(ca_data, list):
            policies = ca_data
        elif isinstance(ca_data, dict) and 'error' not in ca_data:
            policies = ca_data.get('value')
        else:
            policies = None
        if not isinstance(policies, list):
            return not_evaluated(
                criteriaKey,
                "The Conditional Access policies were not read (no policy list), so the absence of a policy "
                "requiring MFA is not evidence that none exists",
                validation)

        mfa_method_types = ['microsoftauthenticator', 'fido2', 'softwareoath', 'temporaryaccesspass']
        enabled_methods = []
        added_methods = []
        external_methods = []
        other_member_methods = []
        guest_only_email = False
        for method in method_configs:
            if not isinstance(method, dict):
                continue
            if str(method.get('state') or 'disabled').lower() != 'enabled':
                continue
            if is_external_method(method):
                external_methods.append(str(method.get('displayName') or method.get('id') or 'external method')[:60])
            elif str(method.get('id') or '').lower() in mfa_method_types:
                enabled_methods.append(str(method.get('id')))
            elif (str(method.get('id') or '').lower() in ADDED_MFA_METHOD_TYPES
                    or (str(method.get('id') or '').lower() == 'x509certificate' and cba_multifactor(method))):
                enabled_methods.append(str(method.get('id')))
                added_methods.append(str(method.get('id')))
            elif (str(method.get('id') or '').lower() == 'email' and isinstance(method.get('includeTargets'), list)
                    and len(method.get('includeTargets')) == 0):
                # Email OTP with no include targets reaches B2B guests only, not members.
                guest_only_email = True
            else:
                other_member_methods.append(str(method.get('id') or 'unknown')[:40])

        methods_available = len(enabled_methods) > 0

        # 2. Check conditional access policies — is MFA enforced for all users?
        policies_enforcing_mfa_all_users = []
        set_aside = []
        mfa_user_conditions = []
        group_candidates = []
        split_on_all_apps = 0
        split_app_exclusions = None
        split_app_includes = set()

        for policy in policies:
            if not isinstance(policy, dict) or policy.get('state') != 'enabled':
                continue
            grant_controls = policy.get('grantControls') or {}
            built_in_controls = grant_controls.get('builtInControls') or []
            builtin_mfa = 'mfa' in built_in_controls
            grade = "" if builtin_mfa else strength_grade(grant_controls)
            if not builtin_mfa and grade not in ("mfa", "unknown"):
                continue
            if grade == "mfa" and not mfa_only_grant(policy):
                # Under OR another control can satisfy the policy instead of the strength.
                continue

            conditions = policy.get('conditions') or {}
            users = conditions.get('users') or {}
            include_users = users.get('includeUsers') or []
            include_groups = users.get('includeGroups') or []

            targets_all = 'All' in include_users or 'all' in include_users
            targets_groups = len(include_groups) > 0

            if targets_all or targets_groups:
                why = set_aside_reason(conditions, users, targets_all)
                if why:
                    set_aside.append((short_name(policy.get('displayName')), why))
                    if why == GROUP_REASON and group_candidate(policy, conditions, users):
                        group_candidates.append((short_name(policy.get('displayName')), users))
                    if why in SPLIT_REASONS:
                        applications = as_dict(conditions.get("applications"))
                        if all_apps(conditions):
                            split_on_all_apps = split_on_all_apps + 1
                            apps_out = set(lowered(applications.get("excludeApplications")))
                            split_app_exclusions = apps_out if split_app_exclusions is None \
                                else split_app_exclusions & apps_out
                        else:
                            split_app_includes = split_app_includes | set(lowered(applications.get("includeApplications")))
                    continue
                if grade == "unknown":
                    set_aside.append((short_name(policy.get('displayName')), STRENGTH_UNKNOWN_REASON))
                    continue
                policies_enforcing_mfa_all_users.append(policy.get('displayName'))
                mfa_user_conditions.append(users)

        # Row 36B (c): at most one excluded group in total across the counting policies, and not one whose member
        # list was read and holds more accounts than break-glass allows.
        excluded_groups = set()
        for users in mfa_user_conditions:
            excluded_groups = excluded_groups | object_ids(users.get("excludeGroups"))
        if excluded_groups:
            memberships = read_memberships(data)[0] if any(k in data for k in MEMBERSHIP_KEYS) else {}
            kept_names = []
            kept_users = []
            for index in range(len(mfa_user_conditions)):
                name = policies_enforcing_mfa_all_users[index]
                users = mfa_user_conditions[index]
                groups = object_ids(users.get("excludeGroups"))
                why = ""
                if groups and len(excluded_groups) > MAX_EXCLUDED_GROUPS:
                    why = GROUPS_TOTAL_REASON
                elif [g for g in groups if len(memberships.get(g) or ()) > MAX_EXCLUDED_ACCOUNTS]:
                    why = GROUP_SIZE_REASON
                if why:
                    set_aside.append((short_name(name), why))
                else:
                    kept_names.append(name)
                    kept_users.append(users)
            policies_enforcing_mfa_all_users = kept_names
            mfa_user_conditions = kept_users

        mfa_enforced_for_users = len(policies_enforcing_mfa_all_users) > 0
        input_summary = {
            "enabledMethods": len(enabled_methods),
            "externalMethods": external_methods,
            "mfaUserPolicies": len(policies_enforcing_mfa_all_users)
        }
        details = {
            "mfaMethodsAvailable": methods_available,
            "enabledMethods": enabled_methods,
            "externalMethods": external_methods,
            "policiesEnforcingMFAForUsers": policies_enforcing_mfa_all_users
        }
        if set_aside:
            details["policiesSetAside"] = [name + " (" + why + ")" for name, why in set_aside]

        # 3. An external authentication method (for example Cisco Duo) enforces its own factors,
        # which Entra cannot see. When it stands in for every Microsoft MFA method, the check is
        # not evaluated; it is never a FAIL (J.J., 3 Oct 2026).
        classic_available = len(enabled_methods) > len(added_methods)
        if (not classic_available and external_methods
                and not (methods_available and mfa_enforced_for_users)):
            findings = []
            if mfa_enforced_for_users:
                findings.append("Conditional Access policies requiring MFA for users: "
                                + ", ".join(str(p)[:80] for p in policies_enforcing_mfa_all_users[:3]))
            return not_evaluated(
                criteriaKey,
                "MFA is provided by an external authentication method (e.g. Duo); Entra cannot grade it. "
                "Enabled external method(s): " + ", ".join(external_methods)
                + "; no Microsoft MFA method is enabled in the authentication methods policy",
                validation, input_summary=input_summary, extra=details, findings=findings)

        # 3b. No method that targets members is enabled (nothing, or guest-only Email OTP): the methods
        # policy does not govern member sign-in, so it is not evidence either way (J.J., 3 and 5 Oct 2026).
        # While the policy is still migrating (preMigration, migrationInProgress) the empty member method list is
        # explained by the migration itself: the legacy per-user MFA and SSPR policies still decide which methods
        # members can use and cannot be read here. The value stays None; the reason names the state, as in 3c, so
        # the next step (complete the migration) is the tenant's.
        if not methods_available and not external_methods and not other_member_methods:
            details["guestOnlyEmail"] = guest_only_email
            unmigrated = migration_pending(auth_methods)
            if unmigrated:
                return not_evaluated(
                    criteriaKey,
                    migration_reason(unmigrated, "method that targets members"
                                     + (" (Email one-time passcode is enabled for B2B guests only)"
                                        if guest_only_email else "")),
                    validation, input_summary=input_summary, extra=details)
            return not_evaluated(
                criteriaKey,
                "No authentication method that targets members is enabled"
                + (" (Email one-time passcode is enabled for B2B guests only)" if guest_only_email else "")
                + ", so the authentication methods policy does not show whether MFA is enforced for users",
                validation, input_summary=input_summary, extra=details)

        # 3c. Methods are listed but none of them counts as MFA while the policy is still migrating: the legacy
        # per-user MFA and SSPR policies may enable Microsoft Authenticator or OATH codes, so the new policy
        # alone is not evidence that no MFA method is available (not a FAIL).
        # Only when the method list is the sole failing input: an all-users MFA policy, or a policy whose scope is
        # unknown (a risk-only or narrowed policy is never all-user enforcement, so it keeps its False).
        # Row 36B (a): several narrowed or app-excluding All-users policies, at least one on all apps, may together
        # cover every sign-in; their union is not judged, so they keep the key not evaluated instead of False.
        # An app that every all-apps one excludes and no app-scoped one includes is a proven gap (rule (b)): False.
        split = [(name, why) for name, why in set_aside if why in SPLIT_REASONS]
        app_gap = (split_app_exclusions or set()) - split_app_includes
        split_unknown = len(split) > 1 and split_on_all_apps > 0 and not app_gap
        scope_unknown = [(name, why) for name, why in set_aside
                         if why != RISK_REASON and (split_unknown or why not in SPLIT_REASONS)]
        pending = migration_pending(auth_methods)
        if pending and not methods_available and (
                mfa_enforced_for_users or (ALL_USERS_TARGET_MODE == "unevaluated" and scope_unknown)):
            return not_evaluated(
                criteriaKey,
                migration_reason(pending, "Microsoft Authenticator, FIDO2, OATH or Temporary Access Pass method"),
                validation, input_summary=input_summary, extra=details)

        membership_note = ""
        if (ALL_USERS_TARGET_MODE == "unevaluated" and methods_available and not mfa_enforced_for_users
                and scope_unknown and any(k in data for k in MEMBERSHIP_KEYS)):
            if group_candidates:
                coverage = group_coverage(data, group_candidates)
                details["groupCoverage"] = coverage
                if coverage["coversAll"]:
                    details["policiesEnforcingMFAForUsers"] = coverage["policies"]
                    input_summary["mfaUserPolicies"] = len(coverage["policies"])
                    input_summary["membersTotal"] = coverage["membersTotal"]
                    result = {criteriaKey: True}
                    result.update(details)
                    return create_response(
                        result=result,
                        validation=validation,
                        pass_reasons=[
                            f"MFA methods enabled: {', '.join(enabled_methods)}",
                            "MFA enforced for users via group-scoped policies "
                            + ", ".join('"' + n + '"' for n in coverage["policies"][:SET_ASIDE_SHOWN])
                            + f": all {coverage['membersTotal']} enabled member accounts are covered, "
                            f"{coverage['membersCovered']} through the included groups or included users and "
                            f"{coverage['excludedCount']} excluded by name (group membership read)"],
                        input_summary=input_summary)
                outcome = members_outside_verdict(criteriaKey, data, policies, group_candidates, coverage,
                                                  enabled_methods, validation, input_summary, details)
                if outcome is not None:
                    return outcome
                membership_note = "; group membership was read: " + coverage_detail(
                    coverage, details.get("membersOutsideUndecided", ""))
            else:
                # WI-3a: no group candidate, but a whole membership read can still show members outside every policy.
                coverage = group_coverage(data, [])
                outcome = members_outside_verdict(criteriaKey, data, policies, [], coverage, enabled_methods,
                                                  validation, input_summary, details)
                if outcome is not None:
                    return outcome
                membership_note = ("; group membership was read, but no set-aside policy is one it can decide (each "
                                   "is narrowed by apps, platform, client type, location or risk, includes a role, "
                                   "or excludes a group, role or guests)")
                if details.get("membersOutsideUndecided"):
                    membership_note += ", and members outside cannot be counted: " + details["membersOutsideUndecided"]
        if (ALL_USERS_TARGET_MODE == "unevaluated" and methods_available and not mfa_enforced_for_users
                and scope_unknown):
            scoped = [(name, why) for name, why in scope_unknown if why not in SPLIT_REASONS]
            lead = []
            if scoped:
                names = ", ".join('"' + name + '"' for name, _ in scoped[:SET_ASIDE_SHOWN])
                more = len(scoped) - SET_ASIDE_SHOWN
                lead.append("MFA is required only by policies scoped to groups or with exclusions (" + names
                            + (f" and {more} more" if more > 0 else "") + ")"
                            + (membership_note if membership_note else "; group membership is not read"))
            if split_unknown:
                names = ", ".join('"' + name + '"' for name, _ in split[:SET_ASIDE_SHOWN])
                more = len(split) - SET_ASIDE_SHOWN
                lead.append(f"MFA for all users is split across {len(split)} policies that each apply only to some "
                            "apps, platforms, client app types, locations or devices (" + names
                            + (f" and {more} more" if more > 0 else "") + "), so no single policy proves it and "
                            "their union is not judged")
            return not_evaluated(
                criteriaKey,
                "; ".join(lead) + ", so coverage of all users cannot be confirmed; " + set_aside_text(set_aside),
                validation, input_summary=input_summary, extra=details)

        is_enforced = methods_available and mfa_enforced_for_users
        uncovered, named_total, mfa_scope = mfa_coverage(mfa_user_conditions)
        input_summary = with_affected(dict(input_summary), uncovered)
        if mfa_enforced_for_users and mfa_scope is not None:
            input_summary["mfaScope"] = mfa_scope[:MAX_NAMED]

        if methods_available:
            pass_reasons.append(f"MFA methods enabled: {', '.join(enabled_methods)}")
        else:
            fail_reasons.append("No MFA authentication methods enabled at the tenant level")
            recommendations.append("Enable MFA methods (Microsoft Authenticator, FIDO2, or Software OATH) in authentication methods policy")

        if mfa_enforced_for_users:
            pass_reasons.append(f"MFA enforced for users via {len(policies_enforcing_mfa_all_users)} policies: {', '.join(str(p) for p in policies_enforcing_mfa_all_users[:3])}")
        else:
            fail_reasons.append("No enabled conditional access policies requiring MFA for all users"
                                + ("; " + set_aside_text(set_aside) if set_aside else ""))
            recommendations.append("Create a conditional access policy requiring MFA that targets All Users or relevant groups")

        if is_enforced and (uncovered or mfa_scope is not None):
            line = ""
            if uncovered:
                line = "; " + affected_line("Conditional Access policies requiring MFA for users", uncovered,
                                            named_total, "users, groups or roles named in those policies are "
                                            "covered by none of them")
            if mfa_scope is not None:
                line = (line + "; no MFA policy targets all users, MFA reaches only: "
                        + (name_list(mfa_scope) if mfa_scope else "no one named"))
            pass_reasons[0] = pass_reasons[0] + line
            recommendations.append("Review the accounts named above: remove each MFA exclusion that is not a "
                                   "documented break-glass account, and target the MFA policy at All users")

        result = {criteriaKey: is_enforced}
        result.update(details)
        return create_response(
            result=result,
            validation=validation,
            pass_reasons=pass_reasons,
            fail_reasons=fail_reasons,
            recommendations=recommendations,
            input_summary=input_summary
        )

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            api_errors=[f"Transformation error: {str(e)}"]
        )
