"""
Transformation: legacyAuthBlocked
Vendor: Microsoft Entra ID  |  Category: Multifactor Authentication
Evaluates: Whether legacy authentication protocols are blocked

Legacy clients are the Conditional Access clientAppTypes exchangeActiveSync and other (POP, IMAP, SMTP AUTH and
other basic-auth protocols). True when at least one enabled policy blocks them.

Input: GET /v1.0/identity/conditionalAccess/policies. The Azure MFA workflow may merge
GET /v1.0/policies/identitySecurityDefaultsEnforcementPolicy into the same body under "securityDefaults" (the policy
list stays at the top, so a transform that does not know the key reads the same list). The keyed shape
{"conditionalAccessPolicies": ..., "securityDefaults": ...} is read too.

Security Defaults (Entra MFA review): when that read shows isEnabled true, Microsoft blocks legacy authentication for
every account, so the key is True whatever the policy list holds (Conditional Access cannot be enabled alongside
Security Defaults). A Security Defaults read that is absent, refused or unreadable changes nothing.

Not evaluated (value None, dataCollection.status "error"; Entra MFA review, decision 16 Oct 2026): a policy list that was
not read is not evidence that nothing blocks legacy clients, so these never read False:
- an error envelope, a refused read (vendorErrorAsResponse), a workflow step error, input validation failure, or a
  body with no policy list;
- an empty list: a tenant with no Conditional Access policy may block legacy authentication through Security
  Defaults (not read, or read as off) or Exchange Online authentication policies (not read);
- a policy that is not an object;
- a partial list (@odata.nextLink still present or paginationTruncated) with no blocking policy on the pages read.
False stays only when the whole list was read, holds at least one policy, and no enabled policy blocks legacy
clients.

Named evidence (#101): the reasons name the accounts the block does not reach, capped at 20 plus "and N more":
every user, group and directory role named in an enabled blocking policy that no blocking policy covers (a policy
covers a principal when it includes it, directly or through All users, and does not exclude it), and the user,
group or role scope when no blocking policy targets all users. Coverage is computed on the ids as the policies
list them; group and role membership is not expanded (the group-membership rule below names members). Microsoft Graph returns object ids, not names, so the
reasons carry ids prefixed with their kind.

Coverage (Entra MFA review, overstated passes, decision 18 Oct 2026): a block counts only when the blocking policies
together reach all users. That needs a blocking policy that includes All users and does not exclude everyone, and,
after crediting every principal another blocking policy includes, at most MAX_BREAK_GLASS named accounts or one group
left outside (the break-glass limit, see below), no directory role left outside, and guests not excluded by every
All-users block. Otherwise:
- blocks that reach only named users (no All users, no group or role): False, the block misses everyone else;
- blocks whose reach depends on group or role membership (scoped to groups or roles, or leaving a group, a role,
  guests or more than MAX_BREAK_GLASS accounts outside): not evaluated (value None, dataCollection.status
  "error"), unless the group-membership read below decides it.
Break-glass (row 36B (c), decision 18 Oct 2026): instead of at most MAX_BREAK_GLASS named accounts, one group
(MAX_BREAK_GLASS_GROUPS) may be left outside, with no named account and no role; the pass reason names it. Two
All-users blocks that exclude different groups credit each other only by principal, and a member of both groups is
outside both, so more than one distinct group excluded by All-users blocks and included by no block also reads not
evaluated.

Names from the payload (tracker row 61, no extra call): a directory role is a role TEMPLATE id that is the same in
every tenant, so a built-in role is shown with its name (ROLE_NAMES, from Microsoft's "Microsoft Entra built-in
roles" reference). Each named exemption also says which blocking policy excludes it, by the policy's displayName.
User and group names are not in the Conditional Access payload and are not looked up. The id lists in
inputSummary are unchanged.

Group membership (7 Dec 2026; the shapes and rules of ismfaenforcedforusers.py and entra_ca_mfa_coverage.py): when
the merged input also carries any of
  "workforceUsers": the enabled Member accounts (GET /v1.0/users?$select=id,accountEnabled,userType&$filter=...),
  "caPolicyGroups": {"groupIds": [{"id": ...}, ...]}, the group ids the enabled policies include or exclude,
  "groupMembers": one GET /v1.0/groups/{id}/transitiveMembers/microsoft.graph.user?$select=id body per group id,
                  paired with groupIds by position,
an All-users block left unproven by an excluded group or more than MAX_BREAK_GLASS accounts is judged on the enabled
Member accounts (guests and disabled accounts are not members of the workforce, as in ismfaenforcedforusers.py). A
blocking policy reaches a member when it includes them (All users, an included user, or an included group read
whole) and excludes them neither by name nor through an excluded group read whole. Then:
- True when every enabled member is reached by some blocking policy, except at most MAX_BREAK_GLASS accounts that a
  block excludes by name or through an excluded group read whole holding at most MAX_BREAK_GLASS accounts (the
  break-glass rule of ismfaenforcedforusers.py, 36B c); guests must still be inside an All-users block and the
  policy list must name no excluded role or unread group a member could hide behind;
- False when, reading every unknown in the block's favour (an excluded role excludes nobody), enabled members are
  still outside every block beyond break-glass: the fail reason names them (capped at MAX_NAMED); break-glass
  accounts are not counted. A False needs the policy list read whole, every group a blocking policy includes or
  excludes read whole, and no included role (stricter than ismfaenforcedforusers.py, where an unread excluded group
  excludes nobody);
- not evaluated otherwise, with the reason: the member list not read whole or empty, a group read refused, a
  fan-out with item errors or truncation (iterateStats, itemErrors, iterateTruncated), member lists that cannot be
  paired with the group ids, an unread excluded group, an excluded role, guests outside, or a partial policy list.
One excluded group that the id rule already allows (MAX_BREAK_GLASS_GROUPS) is judged the same way when its member
list was read whole and holds more than MAX_BREAK_GLASS accounts: such a group is not break-glass (GROUP_SIZE_REASON
in ismfaenforcedforusers.py). With none of the three keys present the output is unchanged. Blocks that do not
include All users (scoped to groups or roles) are not judged from membership.
"""
import json
from datetime import datetime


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
                    recommendations=None, input_summary=None, transformation_errors=None,
                    api_errors=None, additional_findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if (api_errors or []) else "success", "errors": api_errors or []},
            "validation": {"status": validation.get("status", "unknown"), "errors": validation.get("errors", []), "warnings": validation.get("warnings", [])},
            "transformation": {"status": "error" if (transformation_errors or []) else "success", "errors": transformation_errors or [], "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [], "recommendations": recommendations or [], "additionalFindings": additional_findings or []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "1.0", "transformationId": "legacyAuthBlocked", "vendor": "Microsoft Entra ID", "category": "Multifactor Authentication"}
        }
    }


MAX_NAMED = 20
MAX_BREAK_GLASS = 2
MAX_BREAK_GLASS_GROUPS = 1
LEGACY_CLIENTS = ['exchangeActiveSync', 'other']
EXCLUDE_FIELDS = [('excludeUsers', 'user'), ('excludeGroups', 'group'), ('excludeRoles', 'role')]
INCLUDE_FIELDS = [('includeUsers', 'user'), ('includeGroups', 'group'), ('includeRoles', 'role')]
# Graph keywords, not principals.
SPECIAL_PRINCIPALS = {'user:All', 'user:None', 'user:GuestsOrExternalUsers', 'group:All', 'role:All'}
MAX_POLICY_NAME = 60
MEMBERSHIP_KEYS = ("workforceUsers", "caPolicyGroups", "groupMembers")
USER_KEYWORDS = ("all", "none", "guestsorexternalusers")
# Built-in directory role template ids (the same in every tenant), from
# https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference
ROLE_NAMES = {
    '62e90394-69f5-4237-9190-012177145e10': 'Global Administrator',
    'e8611ab8-c189-46e8-94e1-60213ab1f814': 'Privileged Role Administrator',
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13': 'Privileged Authentication Administrator',
    '29232cdf-9323-42fd-ade2-1d097af3e4de': 'Exchange Administrator',
    '31392ffb-586c-42d1-9346-e59415a2cc4e': 'Exchange Recipient Administrator',
    'f28a1f50-f6e7-4571-818b-6a12f2af6b6c': 'SharePoint Administrator',
    'fe930be7-5e62-47db-91af-98c3a49a38b1': 'User Administrator',
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3': 'Application Administrator',
    '158c047a-c907-4556-b7ef-446551a6b5f7': 'Cloud Application Administrator',
    '194ae4cb-b126-40b2-bd5b-6091b380977d': 'Security Administrator',
    '5d6b6bb7-de71-4623-b4af-96380a352509': 'Security Reader',
    '5f2222b1-57c3-48ba-8ad5-d4759f1fde6f': 'Security Operator',
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9': 'Conditional Access Administrator',
    'f2ef992c-3afb-46b9-b7cf-a126ee74c451': 'Global Reader',
    '729827e3-9c14-49f7-bb1b-9608f156bbb8': 'Helpdesk Administrator',
    '966707d0-3269-4727-9be2-8c3a10f19b9d': 'Password Administrator',
    'c4e39bd9-1100-46d3-8c65-fb160da0071f': 'Authentication Administrator',
    'b0f54661-2d74-4c50-afa3-1ec803f12efe': 'Billing Administrator',
    '3a2c62db-5318-420d-8d74-23affee5d9d5': 'Intune Administrator',
    '69091246-20e8-4a56-aa4d-066075b2a7a8': 'Teams Administrator',
    '17315797-102d-40b4-93e0-432062caca18': 'Compliance Administrator',
    '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2': 'Hybrid Identity Administrator',
    'fdd7a751-b60b-444a-984c-02652fe8fa1c': 'Groups Administrator',
    'd29b2b05-8046-44ba-8758-1e26182fcf32': 'Directory Synchronization Accounts',
    '88d8e3e3-8f55-4a1e-953a-9b9898b8876b': 'Directory Readers',
    '4a5d8f65-41da-4de4-8968-e035b65339cf': 'Reports Reader',
    '95e79109-95c0-4d8e-aee3-d01accf2d47b': 'Guest Inviter',
    '7698a772-787b-4ac8-901f-60d6b08affd2': 'Cloud Device Administrator',
    '9f06204d-73c1-4d4c-880a-6edb90606fd8': 'Microsoft Entra Joined Device Local Administrator',
}


def name_list(items):
    """At most MAX_NAMED identifiers, then 'and N more'."""
    shown = ", ".join(items[:MAX_NAMED])
    if len(items) > MAX_NAMED:
        shown = shown + " and " + str(len(items) - MAX_NAMED) + " more"
    return shown


def label(principal, excluded_by=None):
    """'kind:id' plus what the payload already says about it: a built-in role's name and the blocking policies that
    exclude it. Nothing is looked up."""
    notes = []
    if principal.startswith('role:'):
        role = ROLE_NAMES.get(principal[5:].lower())
        if role:
            notes.append(role)
    names = (excluded_by or {}).get(principal) or []
    if names:
        shown = ", ".join(names[:2])
        if len(names) > 2:
            shown = shown + " and " + str(len(names) - 2) + " more"
        notes.append("excluded by " + shown)
    if notes:
        return principal + " (" + "; ".join(notes) + ")"
    return principal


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


def as_dict(value):
    return value if isinstance(value, dict) else {}


def unread_body(body):
    """True when a Graph body is an error, a refusal or a workflow step error rather than data."""
    return (not isinstance(body, dict) or "error" in body or "vendorErrorAsResponse" in body
            or body.get("stepError") is True)


def security_defaults_enabled(data):
    """True only when the merged Security Defaults read shows isEnabled true; anything else is no evidence."""
    defaults = data.get("securityDefaults") if isinstance(data, dict) else None
    if unread_body(defaults):
        return False
    enabled = defaults.get("isEnabled")
    if isinstance(enabled, str) and enabled.strip().lower() in ("true", "false"):
        enabled = enabled.strip().lower() == "true"
    return enabled is True


def policy_list(data):
    """(policies, partial, reason). policies is None with a reason when the list was not read."""
    if not isinstance(data, dict):
        return None, False, "the Conditional Access policy list was not read (no response body)"
    body = data.get("conditionalAccessPolicies") if "conditionalAccessPolicies" in data else data
    if unread_body(body):
        return None, False, "the Conditional Access policy list was not read (Microsoft Graph returned an error or refused the read)"
    policies = body.get("value")
    if not isinstance(policies, list):
        return None, False, "the Conditional Access policy list was not read (no policy list in the response)"
    for p in policies:
        if not isinstance(p, dict):
            return None, False, "the Conditional Access policy list was not read whole (an entry is not a policy)"
    next_link = body.get("@odata.nextLink")
    partial = body.get("paginationTruncated") is True or (
        isinstance(next_link, str) and next_link.strip() not in ("", "None", "null"))
    return policies, partial, ""


def lowered(values):
    return [str(v).strip().lower() for v in values] if isinstance(values, list) else []


def blocking_policies(policies):
    """The enabled policies whose only grant is block and whose client app types include a legacy client."""
    return [
        p for p in policies
        if p.get('state') == 'enabled'
        and any(
            client_type in p.get('conditions', {}).get('clientAppTypes', [])
            for client_type in LEGACY_CLIENTS
        )
        and p.get('grantControls', {}).get('builtInControls') == ['block']
    ]


def all_users_reach(legacy_block):
    """(everyone_excluded, guests_inside) over the All-users blocking policies."""
    everyone_excluded = True
    guests_inside = False
    for p in legacy_block:
        users = p.get('conditions', {}).get('users', {})
        if not isinstance(users, dict) or "all" not in lowered(users.get('includeUsers')):
            continue
        excluded = lowered(users.get('excludeUsers'))
        if "all" in excluded:
            continue
        everyone_excluded = False
        if "guestsorexternalusers" not in excluded and not users.get('excludeGuestsOrExternalUsers'):
            guests_inside = True
    return everyone_excluded, guests_inside


def block_coverage(legacy_block, all_users, scoped, exempt):
    """("all", ""), ("named", reason) or ("unproven", reason) for the blocking policies together (see the header)."""
    if not all_users:
        if [x for x in scoped if x.startswith("group:") or x.startswith("role:")]:
            return "unproven", ("the blocking policies target groups or directory roles, not all users, and their "
                                "membership is not read")
        return "named", "the blocking policies target named accounts only, not all users"
    everyone_excluded, guests_inside = all_users_reach(legacy_block)
    if everyone_excluded:
        return "named", "every All-users blocking policy also excludes all users"
    outside = []
    if not guests_inside:
        outside.append("guests or external users")
    groups = [x for x in exempt if x.startswith("group:")]
    roles = [x for x in exempt if x.startswith("role:")]
    accounts = [x for x in exempt if x.startswith("user:")]
    # A member of several excluded groups is outside every All-users block when each block excludes one of them and
    # no block includes those groups: more than one such group is not break-glass.
    included = set()
    for p in legacy_block:
        included = included | set(principals(as_dict(as_dict(p.get('conditions')).get('users')), INCLUDE_FIELDS))
    uncredited = set()
    for p in legacy_block:
        users = as_dict(as_dict(p.get('conditions')).get('users'))
        if "all" not in lowered(users.get('includeUsers')) or "all" in lowered(users.get('excludeUsers')):
            continue
        out_here = set(principals(users, [('excludeGroups', 'group')])) - included
        if not out_here:
            uncredited = set()
            break
        uncredited = uncredited | out_here
    if len(groups) > MAX_BREAK_GLASS_GROUPS or (groups and accounts):
        outside.append(str(len(groups)) + " group(s)" + (" and named accounts" if accounts else "")
                       + " (break-glass is at most " + str(MAX_BREAK_GLASS) + " accounts or "
                       + str(MAX_BREAK_GLASS_GROUPS) + " group)")
    elif len(uncredited) > MAX_BREAK_GLASS_GROUPS:
        outside.append("members of " + str(len(uncredited)) + " groups excluded by different All-users blocks "
                       "(a member of more than one is outside every block)")
    if roles:
        outside.append(str(len(roles)) + " directory role(s)")
    if len(accounts) > MAX_BREAK_GLASS:
        outside.append(str(len(accounts)) + " named accounts (more than " + str(MAX_BREAK_GLASS)
                       + " emergency-access accounts)")
    if outside:
        return "unproven", "the block leaves " + ", ".join(outside) + " outside every blocking policy"
    return "all", ""


# --- group membership (same shapes and rules as ismfaenforcedforusers.py; see the header) ---------------------------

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
    out whatever the filter did; an enabled item that does not say its userType, or any item that does not say
    accountEnabled, is not read."""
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
                continue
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
    return bool(data.get("itemErrors")) or data.get("iterateTruncated") is True


KIND_RANK = {"disabled": 0, "member": 1, "guest": 2, "unknown": 3}


def member_kinds(data, bodies_key="groupMembers"):
    """{lower-case id: "disabled", "member", "guest" or "unknown"} over the group member lists. An item says it is
    disabled only with accountEnabled false; an enabled item is a member or a guest only by its userType; an id-only
    item (a read that did not select those fields) is unknown. An id seen twice keeps the less favourable kind."""
    kinds = {}
    bodies = data.get(bodies_key)
    for one in (bodies if isinstance(bodies, list) else []):
        pages = list_pages(one)
        if pages is None:
            continue
        for page in pages:
            for item in page["value"]:
                if not isinstance(item, dict) or not str(item.get("id") or "").strip():
                    continue
                uid = str(item["id"]).strip().lower()
                enabled = item.get("accountEnabled")
                user_type = item.get("userType")
                if enabled is False:
                    kind = "disabled"
                elif enabled is True and isinstance(user_type, str) and user_type.strip():
                    kind = "member" if user_type.strip().lower() == "member" else "guest"
                else:
                    kind = "unknown"
                if uid not in kinds or KIND_RANK[kind] > KIND_RANK[kinds[uid]]:
                    kinds[uid] = kind
    return kinds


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
    for value in (values if isinstance(values, list) else []):
        text = str(value or "").strip().lower()
        if text and text not in USER_KEYWORDS:
            out.add(text)
    return out


def membership_applies(data, legacy_block, coverage, exempt):
    """True when the merged input carries membership and an All-users block is left unproven by its exclusions, or
    leaves outside one group whose member list, read whole, holds more than break-glass allows."""
    if not isinstance(data, dict) or not any([k in data for k in MEMBERSHIP_KEYS]):
        return False
    everyone_excluded, _ = all_users_reach(legacy_block)
    if everyone_excluded:
        return False
    if coverage == "unproven":
        return True
    if coverage != "all":
        return False
    memberships, _ = read_memberships(data)
    groups = [x[6:].strip().lower() for x in exempt if x.startswith("group:")]
    return bool([g for g in groups if len(memberships.get(g) or ()) > MAX_BREAK_GLASS])


def membership_verdict(data, legacy_block, partial):
    """{"value": True, False or None, "outside": member ids, "via": {member id: excluded group ids},
    "breakGlass": member ids, "membersTotal": n or None, "why": reason when None} (see the header)."""
    out = {"value": None, "outside": [], "via": {}, "breakGlass": [], "membersTotal": None, "why": ""}
    workforce = read_workforce(data.get("workforceUsers"))
    if not workforce:
        out["why"] = ("the enabled member account list was not read whole (User.Read.All)" if workforce is None
                      else "no enabled member accounts were read")
        return out
    out["membersTotal"] = len(workforce)
    memberships, refused = read_memberships(data)
    if refused:
        out["why"] = ("Microsoft Graph refused " + str(refused) + " group member read(s) (403): grant the app "
                      "GroupMember.Read.All (or Group.Read.All / Directory.Read.All) and admin consent")
        return out
    if fanout_partial(data, "groupMembers"):
        no_lists = "the group member reads reported item errors or were truncated"
    else:
        no_lists = ""
    # Accounts in an excluded group that are not enabled members: guests, or accounts whose type the read did not
    # give. The workforce list never holds them, so a block that leaves them out must be matched by another block
    # that surely reaches them, or the verdict cannot be True. Disabled accounts cannot sign in and are left out.
    kinds = member_kinds(data)
    others = set()
    for p in legacy_block:
        users = as_dict(as_dict(p.get("conditions")).get("users"))
        for gid in sorted(object_ids(users.get("excludeGroups"))):
            members = memberships.get(gid)
            if members is not None:
                for uid in members - workforce:
                    if kinds.get(uid, "unknown") != "disabled":
                        others.add(uid)
    reached_others = set()  # of those, the accounts some block surely reaches
    upper = set()  # members some block reaches, reading every unknown in the block's favour
    lower = set()  # members some block surely reaches
    break_glass = set()
    via = {}
    no_false = ""
    no_true = ""
    for p in legacy_block:
        users = as_dict(as_dict(p.get("conditions")).get("users"))
        if "all" in lowered(users.get("excludeUsers")):
            continue
        reach = set(workforce) if "all" in lowered(users.get("includeUsers")) else (
            object_ids(users.get("includeUsers")) & workforce)
        # A block that excludes guests or external users is read as reaching none of the others: they may be guests.
        guests_out = ("guestsorexternalusers" in lowered(users.get("excludeUsers"))
                      or bool(users.get("excludeGuestsOrExternalUsers")))
        reach_others = set()
        if not guests_out:
            reach_others = set(others) if "all" in lowered(users.get("includeUsers")) else (
                object_ids(users.get("includeUsers")) & others)
        if object_ids(users.get("includeRoles")):
            no_false = no_false or "a blocking policy includes a directory role whose holders are not read"
        for gid in sorted(object_ids(users.get("includeGroups"))):
            members = memberships.get(gid)
            if members is None:
                no_false = no_false or no_lists or "the member list of a group a blocking policy includes was not read whole"
                continue
            reach = reach | (members & workforce)
            if not guests_out:
                reach_others = reach_others | (members & others)
        named = object_ids(users.get("excludeUsers"))
        known_out = set(named)
        sure = True
        if object_ids(users.get("excludeRoles")):
            sure = False
            no_true = no_true or "a blocking policy excludes a directory role whose holders are not read"
        for gid in sorted(object_ids(users.get("excludeGroups"))):
            members = memberships.get(gid)
            if members is None:
                # Stricter than ismfaenforcedforusers.py, which reads an unread excluded group as excluding nobody and
                # may still fail: here a partial membership read never yields a verdict.
                sure = False
                no_true = no_true or no_lists or "the member list of an excluded group was not read whole"
                no_false = no_false or no_true
                continue
            known_out = known_out | members
            if len(members) <= MAX_BREAK_GLASS:
                break_glass = break_glass | members  # a break-glass group (36B c); a larger group's members stay outside
            for uid in sorted(members & workforce):
                if uid not in via:
                    via[uid] = []
                if gid not in via[uid]:
                    via[uid].append(gid)
        break_glass = break_glass | named
        upper = upper | (reach - known_out)
        if sure:
            lower = lower | (reach - known_out)
            reached_others = reached_others | (reach_others - known_out)

    def glass(outside):
        kept = outside & break_glass
        return outside - kept if len(kept) <= MAX_BREAK_GLASS else outside

    sure_out = glass(workforce - upper)
    if sure_out:
        out["outside"] = sorted(sure_out)
        out["via"] = via
        if partial:
            out["why"] = ("the Conditional Access policy list is partial (a next page was not read), so a blocking "
                          "policy on that page may reach the " + str(len(sure_out)) + " member(s) outside")
        elif no_false:
            out["why"] = no_false + ", so the " + str(len(sure_out)) + " member(s) counted as outside may be reached"
        else:
            out["value"] = False
        return out
    maybe_out = glass(workforce - lower)
    if maybe_out:
        out["why"] = (no_true or "members of an excluded group may be outside every block") + (
            ", so up to " + str(len(maybe_out)) + " enabled member(s) may be outside every block")
        return out
    _, guests_inside = all_users_reach(legacy_block)
    if not guests_inside:
        out["why"] = "every All-users block excludes guests or external users, whose membership is not read"
        return out
    unreached = others - reached_others
    if unreached:
        out["why"] = (str(len(unreached)) + " account(s) in an excluded group are not enabled members (guests, or "
                      "accounts whose type the member read did not give) and no blocking policy surely reaches them")
        return out
    out["value"] = True
    out["breakGlass"] = sorted((workforce - lower) & break_glass)
    return out


def member_labels(ids, via):
    """'user:<id> (in excluded group:<id>, ...)' or 'user:<id> (excluded by name)'."""
    labels = []
    for uid in ids:
        groups = via.get(uid) or []
        if groups:
            shown = ", ".join(["group:" + g for g in groups[:2]])
            if len(groups) > 2:
                shown = shown + " and " + str(len(groups) - 2) + " more"
            labels.append("user:" + uid + " (in excluded " + shown + ")")
        else:
            labels.append("user:" + uid + " (excluded by name)")
    return labels


def evaluate(data):
    """Core evaluation logic."""
    try:
        policies = data.get('value', [])
        legacy_block = blocking_policies(policies)
        result = {
            "legacyAuthBlocked": len(legacy_block) > 0,
            "blockingPolicies": len(legacy_block)
        }
        if legacy_block:
            # Coverage per principal: a principal is blocked when at least one blocking policy includes it
            # (directly or through All users) and that same policy does not exclude it. Every principal named
            # in any blocking policy is checked, so an account excluded from the All-users block and not
            # included by a scoped one is named, even when another policy does not exclude it.
            all_users = False
            scoped = []
            rules = []
            candidates = []
            excluded_by = {}
            for p in legacy_block:
                users = p.get('conditions', {}).get('users', {})
                excluded = set(principals(users, EXCLUDE_FIELDS))
                policy_name = str(p.get('displayName') or p.get('id') or 'an unnamed policy').strip()[:MAX_POLICY_NAME]
                for x in sorted(excluded):
                    if x not in excluded_by:
                        excluded_by[x] = []
                    if policy_name not in excluded_by[x]:
                        excluded_by[x].append(policy_name)
                included = principals(users, INCLUDE_FIELDS)
                includes_all = "user:All" in included
                if includes_all:
                    all_users = True
                rules.append((includes_all, set(included), excluded))
                for x in included:
                    if x not in scoped:
                        scoped.append(x)
                for x in list(excluded) + included:
                    if x not in SPECIAL_PRINCIPALS and x not in candidates:
                        candidates.append(x)
            exempt = sorted(
                x for x in candidates
                if not any((includes_all or x in included) and x not in excluded
                           for includes_all, included, excluded in rules)
            )
            result["exemptPrincipals"] = len(exempt)
            result["exemptPrincipalIds"] = exempt
            result["exemptPrincipalLabels"] = [label(x, excluded_by) for x in exempt]
            if not all_users:
                result["blockScope"] = sorted(scoped)
                result["blockScopeLabels"] = [label(x) for x in sorted(scoped)]
            result["coverage"] = block_coverage(legacy_block, all_users, scoped, exempt)
        return result
    except Exception as e:
        return {"legacyAuthBlocked": False, "error": str(e)}


def transform(input):
    criteriaKey = "legacyAuthBlocked"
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
                api_errors=["Input validation failed: the Conditional Access policy list was not read"]
            )

        if security_defaults_enabled(data):
            return create_response(
                result={criteriaKey: True, "securityDefaultsEnabled": True},
                validation=validation,
                pass_reasons=[f"{criteriaKey} check passed: Security Defaults are enabled, so Microsoft Entra ID blocks "
                              "legacy authentication protocols (POP, IMAP, SMTP AUTH, Exchange ActiveSync) for every "
                              "account"],
                input_summary={criteriaKey: True, "securityDefaultsEnabled": True}
            )

        policies, partial, unread = policy_list(data)
        if policies is None:
            return create_response(result={criteriaKey: None}, validation=validation, api_errors=[unread])
        if not policies:
            return create_response(
                result={criteriaKey: None, "blockingPolicies": 0},
                validation=validation,
                api_errors=["Microsoft Graph returned no Conditional Access policies. Legacy authentication may still "
                            "be blocked by Security Defaults (not read, or read as off) or by Exchange Online "
                            "authentication policies (not read), so an empty list is not evidence either way"]
            )

        eval_result = evaluate({"value": policies})
        if "error" in eval_result:
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                api_errors=["The Conditional Access policy list could not be evaluated: " + str(eval_result["error"])[:200]]
            )
        if partial and not eval_result.get(criteriaKey):
            return create_response(
                result={criteriaKey: None, "blockingPolicies": 0},
                validation=validation,
                api_errors=["The Conditional Access policy list is partial (a next page was not read) and no policy "
                            "on the pages read blocks legacy clients, so a blocking policy may be on a page not read"]
            )
        result_value = eval_result.get(criteriaKey, False)
        exempt = eval_result.get("exemptPrincipalIds") or []
        exempt_labels = eval_result.get("exemptPrincipalLabels") or exempt
        scope = eval_result.get("blockScope")
        scope_labels = eval_result.get("blockScopeLabels") or scope
        extra_fields = {k: v for k, v in eval_result.items()
                        if k not in [criteriaKey, "error", "exemptPrincipalIds", "blockScope",
                                     "exemptPrincipalLabels", "blockScopeLabels", "coverage"]}
        coverage, coverage_why = eval_result.get("coverage") or ("all", "")
        legacy_block = blocking_policies(policies)
        if result_value and membership_applies(data, legacy_block, coverage, exempt):
            found = membership_verdict(data, legacy_block, partial)
            total = found["membersTotal"]
            if found["value"] is True:
                glass = found["breakGlass"]
                summary = {criteriaKey: True, **extra_fields, "membersTotal": total,
                           "breakGlassMembers": len(glass)}
                if exempt:
                    summary["exemptPrincipalIds"] = exempt[:MAX_NAMED]
                reason = (f"{criteriaKey} check passed: {extra_fields.get('blockingPolicies', 0)} enabled Conditional "
                          "Access policy(ies) block legacy clients (POP, IMAP, SMTP AUTH, Exchange ActiveSync) for "
                          f"all {total} enabled member accounts (group membership read): every member a block "
                          "excludes" + (" (" + name_list(exempt_labels) + ")" if exempt else "")
                          + " is reached by another blocking policy")
                if glass:
                    reason = (reason + ", except " + str(len(glass)) + " break-glass account(s) (at most "
                              + str(MAX_BREAK_GLASS) + "): " + name_list(member_labels(glass, {})))
                return create_response(
                    result={criteriaKey: True, **extra_fields, "membersTotal": total,
                            "breakGlassMembers": len(glass)},
                    validation=validation,
                    pass_reasons=[reason],
                    recommendations=(["Confirm the accounts named above are documented break-glass accounts"]
                                     if glass else []),
                    input_summary=summary)
            if found["value"] is False:
                outside = found["outside"]
                summary = {criteriaKey: False, **extra_fields, "membersTotal": total,
                           "membersOutsideCount": len(outside), "membersOutsideIds": outside[:MAX_NAMED],
                           "exemptPrincipalIds": exempt[:MAX_NAMED]}
                return create_response(
                    result={criteriaKey: False, **extra_fields, "membersTotal": total,
                            "membersOutsideCount": len(outside)},
                    validation=validation,
                    fail_reasons=[f"{criteriaKey} check failed: the {extra_fields.get('blockingPolicies', 0)} enabled "
                                  "Conditional Access policy(ies) that block legacy clients leave "
                                  f"{len(outside)} of {total} enabled member accounts outside every block (group "
                                  "membership read; break-glass is at most " + str(MAX_BREAK_GLASS) + " accounts): "
                                  + name_list(member_labels(outside, found["via"]))
                                  + ", so they can still use POP, IMAP, SMTP AUTH and Exchange ActiveSync"],
                    recommendations=["Remove these accounts from the excluded groups, or cover them with another "
                                     "blocking policy; leave at most " + str(MAX_BREAK_GLASS)
                                     + " documented break-glass accounts outside the block"],
                    input_summary=summary)
            coverage = "unproven"
            coverage_why = ((coverage_why or "the block leaves 1 group whose member list holds more than "
                             + str(MAX_BREAK_GLASS) + " accounts outside every blocking policy")
                            + "; group membership was read, but " + found["why"])
        if result_value and coverage != "all":
            summary = {criteriaKey: None if coverage == "unproven" else False, **extra_fields,
                       "exemptPrincipalIds": exempt[:MAX_NAMED]}
            if scope is not None:
                summary["blockScope"] = scope[:MAX_NAMED]
            named = ""
            if exempt or scope is not None:
                named = "; named: " + (name_list(exempt_labels) if exempt else name_list(scope_labels or []) or "no one")
            if coverage == "unproven":
                return create_response(
                    result={criteriaKey: None, **extra_fields},
                    validation=validation,
                    api_errors=["Legacy clients are blocked by " + str(extra_fields.get("blockingPolicies", 0))
                                + " enabled Conditional Access policy(ies), but coverage of all users cannot be "
                                "confirmed: " + coverage_why + named],
                    input_summary=summary)
            return create_response(
                result={criteriaKey: False, **extra_fields},
                validation=validation,
                fail_reasons=[f"{criteriaKey} check failed: no enabled Conditional Access policy blocks legacy "
                              "clients (POP, IMAP, SMTP AUTH, Exchange ActiveSync) for all users: " + coverage_why
                              + named + ", so every other account can still use them"],
                recommendations=["Target the legacy-authentication block at All users, excluding at most "
                                 + str(MAX_BREAK_GLASS) + " documented break-glass accounts"],
                input_summary=summary)
        summary = {criteriaKey: result_value, **extra_fields}
        if exempt:
            summary["exemptPrincipalIds"] = exempt[:MAX_NAMED]
        if scope is not None:
            summary["blockScope"] = scope[:MAX_NAMED]

        pass_reasons = []
        fail_reasons = []
        recommendations = []

        if result_value:
            reason = (f"{criteriaKey} check passed: {extra_fields.get('blockingPolicies', 0)} enabled Conditional "
                      "Access policy(ies) block legacy clients (POP, IMAP, SMTP AUTH, Exchange ActiveSync)")
            if exempt:
                reason = (reason + "; " + str(len(exempt)) + " account(s), group(s) or role(s) not covered by any "
                          "blocking policy can still use them: " + name_list(exempt_labels))
            if scope is not None:
                reason = (reason + "; no blocking policy targets all users, the block reaches only: "
                          + (name_list(scope_labels) if scope else "no one named"))
            pass_reasons.append(reason)
            for k, v in extra_fields.items():
                pass_reasons.append(f"{k}: {v}")
            if exempt or scope is not None:
                recommendations.append("Review the accounts named above: remove each exclusion that is not a "
                                       "documented break-glass account, and target the block at All users")
        else:
            if "error" in eval_result:
                fail_reasons.append(f"{criteriaKey} check failed")
                fail_reasons.append(eval_result["error"])
            else:
                fail_reasons.append(f"{criteriaKey} check failed: no enabled Conditional Access policy blocks "
                                    "legacy clients (POP, IMAP, SMTP AUTH, Exchange ActiveSync), so every account "
                                    "in the tenant can use them")
            recommendations.append(f"Review Microsoft Entra ID configuration for {criteriaKey}")

        return create_response(
            result={criteriaKey: result_value, **extra_fields},
            validation=validation,
            pass_reasons=pass_reasons,
            fail_reasons=fail_reasons,
            recommendations=recommendations,
            input_summary=summary
        )

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            api_errors=[f"Transformation error: {str(e)}"]
        )
