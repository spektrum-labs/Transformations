"""isRDPProtected and isMFARequiredForRemoteAccess for Microsoft Entra ID (Azure AD One-Click), from the
Conditional Access policy list (GET /v1.0/identity/conditionalAccess/policies) and, when the workflow supplies
them, the tenant's group list with membership rules (GET /v1.0/groups?$select=id,displayName,groupTypes,
membershipRule,membershipRuleProcessingState) and the security defaults policy
(GET /v1.0/policies/identitySecurityDefaultsEnforcementPolicy, merged under "securityDefaults"; Policy.Read.All,
the same permission the Conditional Access list already needs).

Source (group-held roles): Microsoft says role-assignable group members are assigned the role indirectly
(https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept); it does not say in terms that Conditional Access
"Directory roles" (https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-users-groups) covers them,
so a group-held role is expanded only when its members were read whole, and stays not evaluated otherwise.

Coverage (2 Oct 2026, J.J.): entra_ca_tenantwide_mfa.py left every group-scoped or client-type-split policy
"not evaluated". This version decides coverage where the data allows it, and stays not evaluated otherwise:
- a policy scoped to user groups covers all users when every included group is a dynamic group whose rule
  selects every (enabled, member) user and whose rule processing is On. Assigned-membership groups, or a group
  missing from the supplied group list, keep the policy "partial" (membership is not read here);
- policies with the same full user reach that differ only in client app types count together (browser plus
  mobileAppsAndDesktopClients is "all");
- exclusions are bounded (3 Oct 2026, master review, the #850 bar): at most 2 user accounts in total may be excluded
  by name (excludeUsers) across the policies that make a key true; they are emergency-access (break-glass) accounts
  and the pass reason names them. More than 2, or ANY excluded group, excluded directory role, guest or external
  user exclusion, or "All" in excludeUsers, keeps the key not evaluated with the reason; such a policy never counts
  towards coverage.
Nothing here can pass a tenant on data it did not read.

Security defaults (3 Oct 2026, J.J.): when no Conditional Access policy is enabled, the tenant's security defaults
policy is read (mutually exclusive with enabled Conditional Access policies in Entra). It never passes either key: it
challenges non-admins only when a sign-in is risky and does not target the Remote Desktop apps. isEnabled true: both
keys read not evaluated with the honest next step (add a Conditional Access policy requiring MFA, or attest). False,
absent, error or unrecognised: not evaluated, because per-user MFA may still apply and is not read here.

Group membership (3 Oct 2026, J.J.): a workforce MFA policy scoped to user groups, and narrowed by nothing else (no
platform, client-type or device-filter narrowing, and in force off the corporate network), is decided from the
groups' membership when the workflow supplies it:
- "workforceUsers": the enabled member accounts (GET /v1.0/users?$select=id,accountEnabled,userType&$filter=
  accountEnabled eq true and userType eq 'Member'&$count=true, ConsistencyLevel: eventual), read whole; when the
  items also carry displayName, an excluded account is named by it in the pass reason, else by its object id;
- "caPolicyGroups": {"groupIds": [{"id": ...}, ...]}, the group ids the enabled policies include (member lists of
  excluded groups are not used: any excluded group keeps the key not evaluated);
- "groupMembers": one GET /v1.0/groups/{id}/transitiveMembers/microsoft.graph.user?$select=id body per group id,
  in the same order (nested groups count, because the read is transitive).
Such policies, together (a union), cover the workforce when every enabled member account is in at least one
included group or listed as an included user, or is one of the at most 2 accounts the policies exclude by name
(counted and named). Any list not read whole (an error, @odata.nextLink still present, an @odata.count that disagrees
with the items, an item with no id, member lists that cannot be paired with the group ids) is not read: a policy
that includes an unread group keeps only the groups that were read. The output carries counts (membersTotal,
membersCovered, excludedCount, uncoveredCount) and the group names; user ids, names or UPNs never appear, except the
at most 2 excluded emergency-access accounts named when a key passes. Members left outside: see below.

Members outside (WI-3a, product decision 16 Nov 2026; same rule as ismfaenforcedforusers.py): when membership was
read whole and some enabled member accounts are reached by NO enabled Conditional Access policy that requires MFA,
the key reads False with the count. That is a measured gap, not a question. "Reached" is read generously, so a
False is never a guess:
- every enabled policy whose grant includes MFA (the built-in "mfa" control or any authentication strength) counts,
  for any app, platform, client type, location or device filter, and under OR as well; only risk-only policies do
  not count;
- a block policy counts only as a full block (full_block_reach: all apps, client types and platforms, no other
  condition); "block legacy authentication" or "block one country" reaches nobody. A block that excludes a named
  location (not read) is undecided: its members are not counted as outside unless something else leaves a member
  outside, and the count is then at least that many;
- enabled security defaults keep the key not evaluated. Per-user MFA is not read here: the fail reason says it may apply;
- "All" users reaches everyone; an unread included group fails nothing; an excluded group read whole excludes its
  members, an excluded role or an unread excluded group nobody;
- a policy that includes a directory role reaches its active holders, read from "roleAssignments" (GET /v1.0/
  roleManagement/directory/roleAssignments?$expand=principal($select=id)); without that list read whole, or with a
  holder that is a group or an untyped non-member, nothing fails. F7 (30 Nov 2026): a holder that is a role-assignable
  group stands for its members when the workflow supplies "roleGroups" ({"groupIds": [...]}, the distinct groups in
  "roleAssignments") and "roleGroupMembers" (one transitiveMembers body per id, in order; the arePrivilegedAccountsCloudOnly shape), that group's list was read
  whole and the fan-out reports no item errors or truncation; otherwise it stays unresolved. A holder that is a
  group of another tenant (its principalOrganizationId differs from the one every enabled-member user and service
  principal holder shares; guests are left out, their id may be their home tenant's: a partner's likely delegated-admin
  group) reaches no member of this tenant, whatever its member read returned; with no such holder, or holders that
  disagree, the tenant is unknown and the group stays as above;
- accounts left outside only because policies exclude them (by name, or through an excluded group read whole of at
  most 2 accounts, whatever the policy's location condition) are emergency access when there are at most 2: not counted.
Members reached only by narrowed policies stay not evaluated (they are inside an MFA-requiring policy).

Why a new file: isrdpprotected.py and ismfarequiredforremoteaccess.py count ANY enabled policy that grants mfa (or
block) for all apps, whoever it targets. On 2026-09-29 "Block legacy authentication", "Require MFA for Guest Users"
and Microsoft-managed "MFA for risky sign-ins" passed them at some tenants. None of them says users must pass MFA.

A workforce MFA policy is enabled (report-only does not enforce), covers all apps (includeApplications
"All"; isRDPProtected also accepts the Remote Desktop / Windows Cloud Login app ids), targets all users
or user groups (not only admin roles, guests or named users), does not fire only for some risk levels,
and carries a real MFA grant ("mfa" in builtInControls or an authenticationStrength, and under operator
OR no other control that could satisfy the policy instead).

Value, per key:
- true: a workforce MFA policy targets all users (includeUsers "All"; at most 2 excluded accounts, named;
  no excluded group, role, or guests/external users) with no platform, device-filter or client-type narrowing (client types "all", or both browser
  and mobileAppsAndDesktopClients), and is in force off the corporate network (no location condition,
  or includeLocations "All" with trusted or named locations excluded);
- true, as well, when the membership read shows group-scoped workforce MFA policies reach every enabled member;
- false, as well, when it shows enabled members that no MFA-requiring policy reaches (members outside, above);
- not evaluated (dataCollection error, None): the only workforce MFA policies are scoped to user groups, platforms,
  client types or named locations, so whether they reach every user and sign-in cannot be read from this list (or the
  membership read was not whole, or every member left outside the groups is reached by a narrowed MFA policy); or the
  covering policies exclude a group, a role, guests/external users or more than 2 accounts; or no policy is enabled
  (security defaults on, off or unread: per-user MFA may apply and is not read here);
- false: policies are enabled and none of them is a workforce MFA policy.
If either key is not evaluated the whole run reports a dataCollection error, so neither key reads a verdict from an
incomplete picture. An error or unrecognised body, or a list still carrying @odata.nextLink, is not evaluated.
"""

import json
from datetime import datetime


KEYS = ("isRDPProtected", "isMFARequiredForRemoteAccess")
SECURITY_DEFAULTS_POLICY_ID = "00000000-0000-0000-0000-000000000005"
RDP_APP_IDS = ("a4a365df-50f1-4397-bc59-1a1564b8bb9c", "270efc09-cd0d-444b-a71f-39af4910ec45",
               "c0d2a505-13b8-4ae0-aa9e-cddd5eab0b12")
MAX_EXCLUDED_ACCOUNTS = 2


def extract_input(value):
    if isinstance(value, (str, bytes)):
        value = json.loads(value.decode("utf-8") if isinstance(value, bytes) else value)
    if isinstance(value, dict) and "data" in value and "validation" in value:
        return value["data"], value["validation"]
    data = value
    for attempt in range(3):
        if not isinstance(data, dict):
            break
        nested = None
        for key in ("api_response", "response", "result", "apiResponse", "Output"):
            if isinstance(data.get(key), (dict, list)):
                nested = data[key]
                break
        if nested is None:
            break
        data = nested
    return data, {"status": "unknown", "errors": [], "warnings": ["Legacy input format"]}


def create_response(result, validation, errors=(), passed=(), failed=(), summary=None):
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if errors else "success", "errors": list(errors)},
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", []),
            },
            "transformation": {"status": "success", "errors": [], "inputSummary": summary or {}},
            "evaluation": {
                "passReasons": list(passed),
                "failReasons": list(failed) + list(errors),
                "recommendations": [],
                "additionalFindings": [],
            },
            "metadata": {
                "evaluatedAt": datetime.utcnow().isoformat() + "Z",
                "schemaVersion": "2.0",
                "transformationId": "entra_ca_mfa_coverage",
                "vendor": "Microsoft Entra ID",
                "category": "Identity and Access Management",
            },
        },
    }


def as_dict(value):
    return value if isinstance(value, dict) else {}


def as_list(value):
    return value if isinstance(value, list) else []


def lowered(values):
    return [str(v).lower() for v in as_list(values)]


def policy_name(policy):
    return str(policy.get("displayName") or policy.get("id"))


def present(value):
    """True when a condition value says something: not None or False, and not an empty list, dict or string."""
    if value is None or value is False:
        return False
    if isinstance(value, (list, dict, str)):
        return len(value) > 0
    return True


def exclusion_block(policy):
    """What a policy excludes beyond named user accounts, as a reason; '' when it excludes at most named accounts.
    Any excluded group (size not counted here), directory role (every holder of it, admins included), guests or
    external users, "All" users, or an exclusion list that cannot be read keeps the policy from proving coverage."""
    users = as_dict(as_dict(policy.get("conditions")).get("users"))
    found = []
    excluded = users.get("excludeUsers")
    if excluded is not None and not isinstance(excluded, list):
        found.append("users in a list that cannot be read")
    raw = [text.strip() for text in lowered(excluded)]
    if "all" in raw:
        found.append("all users")
    if present(users.get("excludeGroups")):
        found.append("a group (its size is not counted here)")
    if present(users.get("excludeRoles")):
        found.append("a directory role (every holder of it, admins included)")
    if present(users.get("excludeGuestsOrExternalUsers")) or "guestsorexternalusers" in raw:
        found.append("guests or external users")
    return ", ".join(found)


def requires_mfa(policy):
    grant = as_dict(policy.get("grantControls"))
    controls = lowered(grant.get("builtInControls"))
    strength = as_dict(grant.get("authenticationStrength")).get("id")
    has_mfa = "mfa" in controls or bool(strength)
    if not has_mfa:
        return False
    others = [c for c in controls if c != "mfa"] + lowered(grant.get("customAuthenticationFactors")) \
        + lowered(grant.get("termsOfUse"))
    if str(grant.get("operator") or "").upper() == "OR" and others:
        return False
    return True


ALL_RISK_LEVELS = set(["high", "medium", "low", "none"])


def risk_only(conditions):
    """True when the policy fires only for some risk levels (all four levels, 'none' included, is no narrowing)."""
    for risk in ("signInRiskLevels", "userRiskLevels", "servicePrincipalRiskLevels"):
        levels = set(lowered(conditions.get(risk)))
        if levels and not ALL_RISK_LEVELS.issubset(levels):
            return True
    return False


def unnarrowed(conditions):
    device_filter = as_dict(as_dict(conditions.get("devices")).get("deviceFilter"))
    if str(device_filter.get("rule") or "").strip():
        return False
    platforms = as_dict(conditions.get("platforms"))
    included_platforms = lowered(platforms.get("includePlatforms"))
    if (included_platforms and "all" not in included_platforms) or as_list(platforms.get("excludePlatforms")):
        return False
    apps = lowered(conditions.get("clientAppTypes"))
    if apps and "all" not in apps and not ("browser" in apps and "mobileappsanddesktopclients" in apps):
        return False
    return True


def covers_remote(conditions):
    locations = conditions.get("locations")
    if not isinstance(locations, dict):
        return True
    include = lowered(locations.get("includeLocations"))
    return not include or "all" in include


ALL_USER_ATOMS = set([
    "user.accountenabled-eqtrue",
    "user.objectid-nenull",
    'user.usertype-eq"member"',
])


def rule_atoms(rule):
    """Split a dynamic membership rule into normalised atoms joined by -and; None if it uses anything else."""
    text = "".join(str(rule or "").lower().split())
    if not text:
        return None
    parts = text.split("-and")
    atoms = []
    for part in parts:
        atom = part
        while atom.startswith("(") and atom.endswith(")"):
            atom = atom[1:-1]
        if "-or" in atom or "(" in atom or ")" in atom or not atom:
            return None
        atoms.append(atom.replace("'", '"'))
    return atoms


def is_all_users_group(group):
    """A dynamic group whose rule selects every enabled member user, with rule processing On."""
    if not isinstance(group, dict):
        return False
    if "dynamicmembership" not in lowered(group.get("groupTypes")):
        return False
    if str(group.get("membershipRuleProcessingState") or "").lower() != "on":
        return False
    atoms = rule_atoms(group.get("membershipRule"))
    return bool(atoms) and all(atom in ALL_USER_ATOMS for atom in atoms)


def user_scope(conditions, groups=None):
    """'all' for every user, 'groups' for user groups, else '' (admins, roles, guests, named users)."""
    users = as_dict(conditions.get("users"))
    if "all" in lowered(users.get("includeUsers")):
        return "all"
    included = as_list(users.get("includeGroups"))
    if included and not as_list(users.get("includeRoles")):
        if isinstance(groups, dict) and all(is_all_users_group(groups.get(str(g).lower())) for g in included):
            return "all"
        return "groups"
    return ""


def client_types(conditions):
    """The client app types a policy covers, as a set of 'browser' and 'mobileappsanddesktopclients'."""
    apps = lowered(conditions.get("clientAppTypes"))
    if not apps or "all" in apps:
        return set(["browser", "mobileappsanddesktopclients"])
    return set(a for a in apps if a in ("browser", "mobileappsanddesktopclients"))


def narrowed_only_by_client_type(conditions):
    """Unnarrowed except for client app types (no device filter, no platform scope)."""
    device_filter = as_dict(as_dict(conditions.get("devices")).get("deviceFilter"))
    if str(device_filter.get("rule") or "").strip():
        return False
    platforms = as_dict(conditions.get("platforms"))
    included_platforms = lowered(platforms.get("includePlatforms"))
    if (included_platforms and "all" not in included_platforms) or as_list(platforms.get("excludePlatforms")):
        return False
    return True


def classify(policy, app_ids, groups=None):
    """'full', 'partial' (an MFA policy for the workforce whose reach cannot be judged here) or ''."""
    if str(policy.get("state") or "").lower() != "enabled" or not requires_mfa(policy):
        return ""
    conditions = as_dict(policy.get("conditions"))
    included_apps = lowered(as_dict(conditions.get("applications")).get("includeApplications"))
    if "all" not in included_apps and not any(app in included_apps for app in app_ids):
        return ""
    scope = user_scope(conditions, groups)
    if not scope or risk_only(conditions):
        return ""
    if scope == "all" and unnarrowed(conditions) and covers_remote(conditions) and not exclusion_block(policy):
        return "full"
    return "partial"


def client_union_full(policies, app_ids, groups):
    """Enabled MFA policies that each reach every user, off-network, narrowed only by client app type, and
    whose client types together cover both browser and desktop/mobile clients. Returns the policies."""
    covered = set()
    used = []
    for policy in policies:
        if classify(policy, app_ids, groups) != "partial" or exclusion_block(policy):
            continue
        conditions = as_dict(policy.get("conditions"))
        if user_scope(conditions, groups) != "all" or not covers_remote(conditions):
            continue
        if not narrowed_only_by_client_type(conditions):
            continue
        covered |= client_types(conditions)
        used.append(policy)
    if covered >= set(["browser", "mobileappsanddesktopclients"]) and len(used) > 1:
        return used
    return []


def read_security_defaults(body):
    """True or False from GET /v1.0/policies/identitySecurityDefaultsEnforcementPolicy; None when the body is absent,
    an error, not that policy, or carries no readable isEnabled."""
    if isinstance(body, list) and len(body) == 1:
        body = body[0]
    if not isinstance(body, dict) or "error" in body:
        return None
    context = str(body.get("@odata.context") or "").lower()
    if "identitysecuritydefaultsenforcementpolicy" not in context \
            and str(body.get("id") or "") != SECURITY_DEFAULTS_POLICY_ID:
        return None
    value = body.get("isEnabled")
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text == "true":
        return True
    if text == "false":
        return False
    return None


def unpaged(page):
    """True when a Graph list page says no pages are left unread."""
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
    """The pages of a Graph list read whole (one page, or a list of pages); None when absent, an error, a vendor
    error returned as data, still paged, missing a value array, or with an @odata.count that disagrees with the
    number of items."""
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
    """Lower-case ids of the enabled member accounts in GET /v1.0/users (filtered to accountEnabled true and
    userType Member); None when the list was not read whole or an item does not say whether it is an enabled
    member. Items that say they are disabled or guests are left out, whatever the filter did."""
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


def read_account_names(body):
    """{lower-case id: displayName} for the workforce list items that carry one; {} when the list was not read whole.
    Used only to name the at most 2 excluded emergency-access accounts in a pass reason."""
    pages = list_pages(body)
    out = {}
    if pages is None:
        return out
    for page in pages:
        for item in page["value"]:
            if not isinstance(item, dict) or not str(item.get("id") or "").strip():
                continue
            name = item.get("displayName")
            if isinstance(name, str) and name.strip():
                out[str(item["id"]).strip().lower()] = name.strip()
    return out


def read_memberships(group_ids, member_bodies):
    """{lower-case group id: set of transitive member user ids, or None when that list was not read whole}.
    The member bodies are paired with the group ids by position, so lists of different lengths pair nothing,
    and a group id read twice is not trusted."""
    holder = as_dict(group_ids)
    ids = holder.get("groupIds")
    out = {}
    if not isinstance(ids, list) or not isinstance(member_bodies, list) or len(ids) != len(member_bodies):
        return out
    seen = set()
    for index in range(len(ids)):
        entry = ids[index]
        gid = entry.get("id") if isinstance(entry, dict) else entry
        key = str(gid or "").strip().lower()
        if not key:
            continue
        if key in seen:
            out[key] = None
            continue
        seen.add(key)
        out[key] = read_ids(member_bodies[index])
    return out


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


USER_KEYWORDS = ("all", "none", "guestsorexternalusers")


def object_ids(values):
    """Lower-case object ids from an includeUsers/excludeUsers/includeGroups/excludeGroups list (keywords dropped)."""
    out = set()
    for value in as_list(values):
        text = str(value or "").strip().lower()
        if text and text not in USER_KEYWORDS:
            out.add(text)
    return out


def excluded_accounts(policies):
    """The user object ids the policies exclude by name (excludeUsers), together."""
    out = set()
    for policy in policies:
        out = out | object_ids(as_dict(as_dict(policy.get("conditions")).get("users")).get("excludeUsers"))
    return out


def account_label(uid, names):
    """An excluded account's display name when the workforce read carried one, else its object id."""
    name = str(as_dict(names).get(uid) or "").strip()
    return name[:80] if name else uid[:40]


def group_name(gid, groups):
    group = as_dict(groups.get(gid)) if isinstance(groups, dict) else {}
    return str(group.get("displayName") or gid)


def group_candidates(enabled, app_ids, groups):
    """Workforce MFA policies scoped to user groups and narrowed by nothing else: no platform, client-type or
    device-filter narrowing, and in force off the corporate network."""
    out = []
    for policy in enabled:
        if classify(policy, app_ids, groups) != "partial" or exclusion_block(policy):
            continue
        conditions = as_dict(policy.get("conditions"))
        if user_scope(conditions, groups) != "groups":
            continue
        if not unnarrowed(conditions) or not covers_remote(conditions):
            continue
        out.append(policy)
    return out


SET_ASIDE_SHOWN = 5
SET_ASIDE_NAME_CHARS = 80
EXCLUSION_LABELS = (("users in a list that cannot be read", "users in a list that cannot be read"),
                    ("all users", "all users"),
                    ("a group (its size is not counted here)", "a group"),
                    ("a directory role (every holder of it, admins included)", "a directory role"),
                    ("guests or external users", "guests or external users"))


def short_name(policy):
    name = policy_name(policy)
    return name if len(name) <= SET_ASIDE_NAME_CHARS else name[:SET_ASIDE_NAME_CHARS - 3] + "..."


def set_aside_reason(policy, groups, candidate, contributed):
    """Why a workforce MFA policy that could not be judged 'full' did not count towards coverage."""
    block = exclusion_block(policy)
    if block:
        labels = [label for long_text, label in EXCLUSION_LABELS if long_text in block]
        return "excludes " + ", ".join(labels or [block])
    conditions = as_dict(policy.get("conditions"))
    why = []
    if not unnarrowed(conditions):
        why.append("narrowed by platform, device filter or client type")
    if not covers_remote(conditions):
        why.append("limited to named locations")
    if why:
        return " and ".join(why)
    if candidate and not contributed:
        return "no user members read in its included groups"
    if user_scope(conditions, groups) != "groups":
        return "its user scope cannot be judged here"
    return ""


def set_aside_text(entries):
    """'policies set aside: "A" (why), "B" (why) and N more', at most SET_ASIDE_SHOWN named."""
    shown = ['"' + name + '" (' + why + ")" for name, why in entries[:SET_ASIDE_SHOWN]]
    more = len(entries) - SET_ASIDE_SHOWN
    return "policies set aside: " + ", ".join(shown) + (f" and {more} more" if more > 0 else "")


def group_coverage(candidates, workforce, memberships, groups):
    """Whether group-scoped MFA policies together reach every enabled member account: (counts, contributing
    policies). The candidates exclude no group, role or guests (group_candidates), only named accounts."""
    covered = set()
    exempt = set()
    used = set()
    unread = set()
    contributing = []
    for policy in candidates:
        users = as_dict(as_dict(policy.get("conditions")).get("users"))
        excluded = object_ids(users.get("excludeUsers"))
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
        covered = covered | (reached - excluded)
        exempt = exempt | excluded
        contributing.append(policy)
    out = {"policies": [policy_name(p) for p in contributing], "memberListRead": workforce is not None,
           "groupsIncluded": sorted(group_name(g, groups) for g in used),
           "groupsUnread": sorted(group_name(g, groups) for g in unread),
           "membersTotal": None, "membersCovered": None, "excludedCount": None, "uncoveredCount": None,
           "coversAll": False}
    if workforce is None:
        return out, contributing
    in_policies = workforce & covered
    excluded_members = (workforce & exempt) - in_policies
    outside = workforce - in_policies - excluded_members
    out["membersTotal"] = len(workforce)
    out["membersCovered"] = len(in_policies)
    out["excludedCount"] = len(excluded_members)
    out["uncoveredCount"] = len(outside)
    out["coversAll"] = bool(workforce) and not outside and bool(contributing)
    return out, contributing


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
    areserviceaccountsinteractivesigninblocked.py and ismfaenforcedforusers.py (test_mfa_members_outside_parity.py)."""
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
    """Lower-case ids of the enabled member accounts that actively hold one of role_ids, from GET /v1.0/roleManagement/
    directory/roleAssignments?$expand=principal($select=id). A holder that is a role-assignable group whose transitive
    member list was read whole (role_groups: {group id: member ids, or None}) stands for its members. None when the
    list was not read whole, or a holder of one of these roles is any other group or an untyped id that is not a
    member account. A group from another tenant (principalOrganizationId differs from the one all member-user and service-principal holders share)
    reaches none of them, and its id goes in partner. Same rule as ismfaenforcedforusers.py."""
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


def members_outside(policies, workforce, memberships, role_body, role_groups=None, partner=None):
    """(ids of the enabled member accounts no enabled MFA-requiring policy reaches, '') or (None, reason) when that
    cannot be decided. Reach is generous (header), so a non-empty set is a measured gap."""
    if not workforce:
        return None, "the enabled member account list was not read whole"
    reached = set()
    named_excluded = set()
    maybe_reached = set()  # reached only by a block that excludes a named location
    for policy in policies:
        if str(policy.get("state") or "").lower() != "enabled":
            continue
        kind = True if asks_mfa(policy) else full_block_reach(policy)
        if kind is False:
            continue
        conditions = as_dict(policy.get("conditions"))
        if risk_only(conditions):
            continue
        users = as_dict(conditions.get("users"))
        reach = set(workforce) if "all" in lowered(users.get("includeUsers")) \
            else object_ids(users.get("includeUsers")) & workforce
        for gid in object_ids(users.get("includeGroups")):
            members = memberships.get(gid)
            if members is None:
                return None, "the member list of a group an MFA policy includes was not read whole"
            reach = reach | (members & workforce)
        roles = object_ids(users.get("includeRoles"))
        if roles:
            holders = role_holders(role_body, roles, workforce, role_groups, partner)
            if holders is None:
                return None, ("an MFA policy includes a directory role whose holders were not read whole (role "
                              "assignments not read, or the role is held by a group whose members were not read whole)")
            reach = reach | holders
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
        return sure, ""
    if glass(workforce - reached):
        return None, "a block policy excludes a named location that was not read, so whether it blocks its members is not known"
    return set(), ""


def partner_note(count):
    """The fail-reason note for role-holding groups of another tenant set aside; '' when there are none."""
    if not count:
        return ""
    return (f"; {count} role-holding group{' belongs' if count == 1 else 's belong'} to another tenant (delegated "
            f"admin) and cover{'s' if count == 1 else ''} none of this tenant's members")


def evaluate(policies, groups=None, security_defaults=None, membership=None, account_names=None, role_body=None,
             role_groups=None):
    """membership: None when the workflow supplied no membership read, else (workforce ids or None, memberships).
    account_names: {lower-case user id: displayName}, used only to name excluded emergency-access accounts.
    role_body: the role-assignment list, read only for MFA policies that include a directory role.
    role_groups: {role-assignable group id: member ids, or None when not read whole}, for group-held roles."""
    enabled = [p for p in policies if str(p.get("state") or "").lower() == "enabled"]
    result = {"enabledPolicyCount": len(enabled), "policyCount": len(policies),
              "groupListRead": isinstance(groups, dict), "groupsRead": len(groups) if isinstance(groups, dict) else 0,
              "securityDefaultsEnabled": security_defaults}
    partner = set()  # role-holding groups of another tenant (delegated admin)
    outside, outside_why = members_outside(enabled, membership[0], membership[1], role_body, role_groups, partner) \
        if enabled and membership is not None else (None, "")
    blocked_why = "security defaults are enabled, and they are not graded here" if security_defaults is True else ""
    for key, app_ids, names in (("isRDPProtected", RDP_APP_IDS, "rdpPolicies"),
                                ("isMFARequiredForRemoteAccess", (), "remoteAccessPolicies")):
        full = [p for p in enabled if classify(p, app_ids, groups) == "full"]
        partial = [p for p in enabled if classify(p, app_ids, groups) == "partial"]
        union = [] if full else client_union_full(enabled, app_ids, groups)
        covering = full or union
        result[names] = []
        result[names + "Partial"] = [policy_name(p) for p in partial]
        result[names + "PartialScoped"] = [policy_name(p) for p in partial if not exclusion_block(p)]
        result[names + "ExclusionFindings"] = [policy_name(p) + " excludes " + exclusion_block(p)
                                               for p in partial if exclusion_block(p)]
        if not covering:
            candidates = group_candidates(enabled, app_ids, groups) if membership is not None else []
            contributing = []
            if candidates:
                coverage, contributing = group_coverage(candidates, membership[0], membership[1], groups)
                result[names + "GroupCoverage"] = coverage
                if coverage["coversAll"]:
                    covering = contributing
            if not covering:
                aside = []
                for p in partial:
                    is_candidate = any(p is c for c in candidates)
                    if is_candidate and any(p is c for c in contributing):
                        continue
                    if is_candidate and membership is None:
                        continue
                    why = set_aside_reason(p, groups, is_candidate, False)
                    if why:
                        aside.append((short_name(p), why))
                result[names + "SetAside"] = [name + " (" + why + ")" for name, why in aside]
                result[names + "SetAsideText"] = set_aside_text(aside) if aside else ""
        if covering:
            accounts = excluded_accounts(covering)
            if len(accounts) > MAX_EXCLUDED_ACCOUNTS:
                result[key] = None
                result[names + "NotProven"] = (
                    "the covering Conditional Access policies (" + ", ".join(policy_name(p) for p in covering)
                    + f") exclude {len(accounts)} user accounts in total (more than {MAX_EXCLUDED_ACCOUNTS} "
                    "emergency-access accounts), so coverage is not proven")
            else:
                result[key] = True
                result[names] = [policy_name(p) for p in covering]
                result[names + "ExcludedAccounts"] = sorted(account_label(a, account_names) for a in accounts)
        elif partial or not enabled:
            result[key] = None
        else:
            result[key] = False
        if result[key] is None and outside:
            if blocked_why:
                result[names + "MembersOutsideUndecided"] = blocked_why
            else:
                result[key] = False
                result[names + "MembersOutside"] = {"membersTotal": len(membership[0]), "outsideCount": len(outside)}
                if partner:
                    result[names + "MembersOutside"]["partnerRoleGroups"] = len(partner)
        elif result[key] is None and outside_why:
            result[names + "MembersOutsideUndecided"] = outside_why
    return result


def read_groups(group_data):
    """{lower-case id: group} from GET /v1.0/groups (one page, a page list, or a merged value list).
    None when absent, an error, or still paged (@odata.nextLink), so no group resolves from a partial list."""
    pages = group_data if isinstance(group_data, list) else [group_data]
    out = {}
    for page in pages:
        if not isinstance(page, dict) or "error" in page:
            return None
        next_link = page.get("@odata.nextLink")
        if isinstance(next_link, str) and next_link.strip() not in ("", "None", "null"):
            return None
        values = page.get("value")
        if not isinstance(values, list):
            return None
        for group in values:
            if isinstance(group, dict) and group.get("id"):
                out[str(group["id"]).lower()] = group
    return out


def group_detail(coverage, undecided=""):
    """The reason a group-scoped policy set was not shown to reach every enabled member account."""
    if not isinstance(coverage, dict):
        return "whether they reach every user and sign-in cannot be read here"
    unread = coverage["groupsUnread"]
    unread_note = ""
    if unread:
        unread_note = f" (member lists not read whole for {len(unread)} group(s): {', '.join(unread)})"
    if not coverage["memberListRead"]:
        return ("the enabled member account list could not be read whole, so whether the included groups reach "
                "every user cannot be read here" + unread_note)
    if not coverage["membersTotal"]:
        return "no enabled member accounts were read, so whether the included groups reach every user cannot be read here"
    if coverage["uncoveredCount"]:
        where = "the included groups that could be read" if unread else "the included groups"
        why = undecided or "each of them is reached by another MFA policy that is narrowed or offers another control"
        return (f"{coverage['uncoveredCount']} of {coverage['membersTotal']} enabled members are outside {where}"
                + unread_note + "; not failed because " + why + ": add them to a group the policy includes, or attest")
    return "whether they reach every user and sign-in cannot be read here" + unread_note


def transform(input):
    try:
        data, validation = extract_input(input)
        if validation.get("status") == "failed":
            raise ValueError("Input validation failed")
        groups = None
        security_defaults = None
        membership = None
        account_names = None
        role_body = None
        role_groups = None
        if isinstance(data, dict) and "conditionalAccessPolicies" in data:
            role_body = data.get("roleAssignments")
            if "paginationStats" in data and as_dict(as_dict(data.get("paginationStats")).get("roleAssignments")).get(
                    "paginationTruncated") is not False:
                role_body = None  # the workflow cut the role list off at its page limit (reportPagination)
            if not fanout_partial(data, "roleGroupMembers"):
                role_groups = read_memberships(data.get("roleGroups"), data.get("roleGroupMembers"))
            group_data = data.get("groups")
            security_defaults = read_security_defaults(data.get("securityDefaults"))
            if any(k in data for k in ("workforceUsers", "caPolicyGroups", "groupMembers")):
                membership = (read_workforce(data.get("workforceUsers")),
                              read_memberships(data.get("caPolicyGroups"), data.get("groupMembers")))
                account_names = read_account_names(data.get("workforceUsers"))
            data = data.get("conditionalAccessPolicies")
            if isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict):
                data = data[0]
            groups = read_groups(group_data)
        if not isinstance(data, dict) or "error" in data:
            raise ValueError("Microsoft did not return the Conditional Access policy list")
        policies = data.get("value")
        if not isinstance(policies, list) or any(not isinstance(p, dict) for p in policies):
            raise ValueError("The Conditional Access response carries no value array of policies")
        if "@odata.context" not in data and not policies:
            raise ValueError("An empty body with no @odata.context is not a Conditional Access policy list")
        next_link = data.get("@odata.nextLink")
        if isinstance(next_link, str) and next_link.strip() not in ("", "None", "null"):
            raise ValueError("The policy list has more pages than were read (@odata.nextLink still present)")
        result = evaluate(policies, groups, security_defaults, membership, account_names, role_body, role_groups)
        passed = []
        failed = []
        errors = []
        for key, names in (("isRDPProtected", "rdpPolicies"), ("isMFARequiredForRemoteAccess", "remoteAccessPolicies")):
            coverage = result.get(names + "GroupCoverage")
            accounts = result.get(names + "ExcludedAccounts") or []
            prefix = ""
            if accounts:
                prefix = f"PASS with {len(accounts)} excluded emergency-access accounts: {', '.join(accounts)}. "
            if result[key] is True and isinstance(coverage, dict) and coverage["coversAll"]:
                passed.append(key + ": " + prefix + "MFA required for all apps by group-scoped policies "
                              + ", ".join(result[names]) + f": all {coverage['membersTotal']} enabled member accounts "
                              f"are covered, {coverage['membersCovered']} through the included groups "
                              f"({', '.join(coverage['groupsIncluded'])}) or included users and "
                              f"{coverage['excludedCount']} excluded by name")
            elif result[key] is True:
                passed.append(key + ": " + prefix + "MFA required of all users for all apps by "
                              + ", ".join(result[names]))
            elif result[key] is False and result.get(names + "MembersOutside"):
                found = result[names + "MembersOutside"]
                word = "account is" if found["outsideCount"] == 1 else "accounts are"
                failed.append(key + f": {found['outsideCount']} of {found['membersTotal']} enabled member {word} "
                              "covered by no enabled Conditional Access policy that requires MFA or blocks sign-in "
                              "(group membership read), so MFA is not required of them at remote sign-in"
                              + " (per-user MFA is not read here: it may apply to them)"
                              + partner_note(found.get("partnerRoleGroups"))
                              + ": add them to an MFA policy, remove the exclusion, or block them from sign-in")
            elif result[key] is False:
                failed.append(key + ": no enabled policy requires MFA of the workforce for all apps (only admins, roles, "
                              "guests, named users, risky sign-ins or specific apps) "
                              f"({result['enabledPolicyCount']} of {result['policyCount']} policies enabled)")
            elif result.get(names + "NotProven"):
                errors.append(key + ": " + result[names + "NotProven"])
            elif result[names + "Partial"]:
                parts = []
                if result[names + "PartialScoped"]:
                    parts.append("MFA for all apps is required by policies scoped to user groups, platforms, "
                                 "client types or named locations (" + ", ".join(result[names + "PartialScoped"])
                                 + "); " + group_detail(coverage, result.get(names + "MembersOutsideUndecided", "")))
                if result.get(names + "SetAsideText"):
                    parts.append(result[names + "SetAsideText"])
                else:
                    for finding in result[names + "ExclusionFindings"]:
                        parts.append(finding + ", so it does not prove coverage")
                errors.append(key + ": " + "; ".join(parts))
            elif result["securityDefaultsEnabled"] is True and key == "isRDPProtected":
                errors.append(key + ": Security defaults are on, but they do not target Remote Desktop sign-ins and "
                              "challenge non-admins by risk only. Add a Conditional Access policy requiring MFA for "
                              "Remote Desktop, or attest.")
            elif result["securityDefaultsEnabled"] is True:
                errors.append(key + ": Security defaults are on: admins always need MFA; other users are challenged "
                              "by risk, not on every remote sign-in. Add a Conditional Access policy requiring MFA, "
                              "or attest.")
            elif result["securityDefaultsEnabled"] is False:
                errors.append(key + ": no Conditional Access policy is enabled and security defaults are off; "
                              "per-user MFA may apply and is not read here")
            else:
                errors.append(key + ": no Conditional Access policy is enabled; security defaults or per-user MFA "
                              "may apply and are not read here")
        return create_response(result, validation, errors=errors, passed=passed, failed=failed, summary=result)
    except Exception as error:
        result = {}
        for key in KEYS:
            result[key] = None
        return create_response(
            result,
            {"status": "failed", "errors": [str(error)], "warnings": []},
            errors=[str(error)],
        )
