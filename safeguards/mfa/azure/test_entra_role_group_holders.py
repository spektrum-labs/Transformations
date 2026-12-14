"""F7: a directory role held by a role-assignable group, in the two members-outside rules
(ismfaenforcedforusers.py and entra_ca_mfa_coverage.py).

An MFA policy that includes a directory role reaches the role's active holders. A holder that is a group stands for
its members only when the workflow read that group's transitive members whole ("roleGroups" + "roleGroupMembers",
the arePrivilegedAccountsCloudOnly shape). Anything else keeps the group unresolved and both keys not evaluated, so
neither a False nor a True ever rests on a member list that was not read. Synthetic tenant only (public repo).
"""
import copy
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location("rgh_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


USERS_MFA = load("ismfaenforcedforusers")
COVERAGE = load("entra_ca_mfa_coverage")

GA = "62e90394-69f5-4237-9190-012177145e10"
G_STAFF = "d0000000-0000-0000-0000-000000000001"
RG1 = "e0000000-0000-0000-0000-000000000001"  # role-assignable groups
RG2 = "e0000000-0000-0000-0000-000000000002"
U = ["b0000000-0000-0000-0000-00000000000%d" % i for i in range(1, 7)]  # 6 enabled members
NEXT = "https://graph.microsoft.com/v1.0/groups/x/transitiveMembers?$skiptoken=y"


def policy(name, include_groups=(), include_roles=()):
    users = {"includeUsers": [], "includeGroups": list(include_groups), "includeRoles": list(include_roles),
             "excludeUsers": [], "excludeGroups": []}
    return {"displayName": name, "state": "enabled",
            "conditions": {"users": users, "applications": {"includeApplications": ["All"]},
                           "clientAppTypes": ["all"]},
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}}


POLICIES = [policy("MFA Staff", include_groups=[G_STAFF]), policy("MFA Admins", include_roles=[GA])]


def roles(*holders):
    """holders: (principal id, @odata.type suffix or None); every assignment is Global Administrator."""
    value = []
    for pid, kind in holders:
        principal = {"id": pid}
        if kind:
            principal["@odata.type"] = "#microsoft.graph." + kind
        value.append({"roleDefinitionId": GA, "principalId": pid, "directoryScopeId": "/", "principal": principal})
    return {"value": value}


def transitive(*ids, **page_extra):
    body = {"value": [{"@odata.type": "#microsoft.graph.user", "id": i, "onPremisesSyncEnabled": None} for i in ids]}
    body.update(page_extra)
    return body


def payload(role_body, role_groups=None, role_members=None, **extra):
    """Staff group holds U[0..2]; U[3..5] are reached, if at all, only through the admin role."""
    b = {"authMethodsPolicy": {"authenticationMethodConfigurations": [{"id": "MicrosoftAuthenticator",
                                                                       "state": "enabled"}]},
         "conditionalAccessPolicies": {"value": copy.deepcopy(POLICIES)},
         "groups": {"value": [{"id": G_STAFF, "displayName": "Staff", "groupTypes": []}]},
         "workforceUsers": {"value": [{"id": i, "accountEnabled": True, "userType": "Member"} for i in U]},
         "caPolicyGroups": {"groupIds": [{"id": G_STAFF}]},
         "groupMembers": [{"value": [{"id": i} for i in U[:3]]}],
         "roleAssignments": role_body}
    if role_groups is not None:
        b["roleGroups"] = {"groupIds": [{"id": g} for g in role_groups]}
    if role_members is not None:
        b["roleGroupMembers"] = role_members
    b.update(extra)
    return b


def verdicts(b):
    """(isMFAEnforcedForUsers, isMFARequiredForRemoteAccess, isRDPProtected)."""
    users = USERS_MFA.transform(copy.deepcopy(b))["transformedResponse"]["isMFAEnforcedForUsers"]
    cov = COVERAGE.transform(copy.deepcopy(b))["transformedResponse"]
    return users, cov["isMFARequiredForRemoteAccess"], cov["isRDPProtected"]


GROUP_HELD = roles((RG1, "group"))


def test_group_held_role_read_whole_expands_and_fails_the_members_left_outside():
    # RG1 holds Global Administrator and has U[3], U[4]; U[5] is in no MFA policy: a measured gap of 1.
    b = payload(GROUP_HELD, [RG1], [transitive(U[3], U[4])])
    assert verdicts(b) == (False, False, False)
    out = COVERAGE.transform(copy.deepcopy(b))["transformedResponse"]
    assert out["remoteAccessPoliciesMembersOutside"] == {"membersTotal": 6, "outsideCount": 1}
    assert USERS_MFA.transform(copy.deepcopy(b))["transformedResponse"]["membersOutsideCount"] == 1


def test_group_held_role_read_whole_covering_everyone_leaves_nobody_outside():
    # Nobody outside: no False, and no pass from the policies alone (a role-scoped policy is never a group candidate;
    # a pass needs per-user MFA evidence, see the per-user test below). A group read whole decides exactly as the same
    # members holding the role directly would.
    b = payload(GROUP_HELD, [RG1], [transitive(U[3], U[4], U[5])])
    assert verdicts(b) == (None, None, None)
    assert verdicts(b) == verdicts(payload(roles((U[3], "user"), (U[4], "user"), (U[5], "user"))))
    out = COVERAGE.transform(copy.deepcopy(b))["transformedResponse"]
    assert "remoteAccessPoliciesMembersOutside" not in out


def test_without_role_group_reads_a_group_holder_stays_unresolved():
    assert verdicts(payload(GROUP_HELD)) == (None, None, None)


def test_group_holder_not_in_the_role_group_list_stays_unresolved():
    assert verdicts(payload(GROUP_HELD, [RG2], [transitive(U[3], U[4])])) == (None, None, None)


@pytest.mark.parametrize("member_body", [
    transitive(U[3], U[4], **{"@odata.nextLink": NEXT}),
    transitive(U[3], U[4], paginationTruncated=True),
    {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}},
    {"vendorErrorAsResponse": {"status": 403, "bodyContains": "Authorization_RequestDenied"}},
    {"error": True, "statusCode": 429, "item": RG1, "errorType": "rate_limited"},  # continueOnItemError slot
    {"stepError": True, "errorSummary": "the vendor returned HTTP 403"},
    {"value": [{"@odata.type": "#microsoft.graph.user"}]},  # an item with no id
    {},
    None,
], ids=["next-link", "truncated", "graph-error", "vendor-error", "item-error", "step-error", "no-id", "empty", "none"])
def test_group_member_list_not_read_whole_stays_unresolved(member_body):
    assert verdicts(payload(GROUP_HELD, [RG1], [member_body])) == (None, None, None)


@pytest.mark.parametrize("role_groups,role_members", [
    ([RG1], []),                                                  # fewer bodies than ids
    ([RG1], [transitive(U[3]), transitive(U[4])]),                # more bodies than ids
    ([RG1, RG1], [transitive(U[3], U[4]), transitive(U[3], U[4])]),  # a group read twice
    ([RG1], {"stepError": True}),                                 # the fan-out step failed (continueOnError)
    ([RG1], transitive(U[3], U[4])),                              # a single body, not a list
], ids=["short", "long", "duplicate", "step-error", "not-a-list"])
def test_misaligned_or_missing_role_group_members_stay_unresolved(role_groups, role_members):
    assert verdicts(payload(GROUP_HELD, role_groups, role_members)) == (None, None, None)


def test_role_groups_step_error_stays_unresolved():
    b = payload(GROUP_HELD, None, [transitive(U[3], U[4])], roleGroups={"stepError": True})
    assert verdicts(b) == (None, None, None)


@pytest.mark.parametrize("stats", [
    {"roleGroupMembers": {"itemErrors": 1, "iterateTruncated": False}},
    {"roleGroupMembers": {"itemErrors": 0, "iterateTruncated": True}},
], ids=["item-errors", "truncated"])
def test_role_group_fanout_partial_stays_unresolved(stats):
    b = payload(GROUP_HELD, [RG1], [transitive(U[3], U[4])], iterateStats=stats)
    assert verdicts(b) == (None, None, None)


def test_role_group_item_errors_do_not_discard_the_policy_group_read():
    # The role-group step's item errors are its own (iterateStats per key): the staff group read still counts, and
    # the user-held role still decides. IS deep-merges iterateStats, so every fan-out has its own entry.
    stats = {"roleGroupMembers": {"itemErrors": 1, "iterateTruncated": False},
             "groupMembers": {"itemErrors": 0, "iterateTruncated": False}}
    b = payload(roles((U[3], "user")), [RG1], [{"error": True, "statusCode": 404, "item": RG1}],
                iterateStats=stats, itemErrors=1)
    assert verdicts(b) == (False, False, False)


@pytest.mark.parametrize("marker", [{"itemErrors": 1}, {"iterateTruncated": True}], ids=["item-errors", "truncated"])
def test_a_fanout_missing_from_iterate_stats_falls_back_to_the_workflow_markers(marker):
    # iterateStats present but with no entry for the role-group fan-out (a partial IS build): that read is unknown,
    # not clean, so the workflow-wide markers decide and the group-held role stays unresolved.
    stats = {"groupMembers": {"itemErrors": 0, "iterateTruncated": False}}
    b = payload(GROUP_HELD, [RG1], [transitive(U[3], U[4])], iterateStats=stats, **marker)
    assert verdicts(b) == (None, None, None)
    # The same body with a clean per-key entry for the role-group fan-out is decided.
    b["iterateStats"]["roleGroupMembers"] = {"itemErrors": 0, "iterateTruncated": False}
    assert verdicts(b) == (False, False, False)


def test_one_unread_group_holder_keeps_the_key_unresolved_even_when_another_is_read():
    b = payload(roles((RG1, "group"), (RG2, "group")), [RG1, RG2],
                [transitive(U[3], U[4], U[5]), transitive(U[5], **{"@odata.nextLink": NEXT})])
    assert verdicts(b) == (None, None, None)


def test_untyped_holder_read_as_a_role_group_expands():
    b = payload(roles((RG1, None)), [RG1], [transitive(U[3], U[4])])
    assert verdicts(b) == (False, False, False)


def test_non_member_ids_in_a_role_group_reach_nobody():
    # A guest, service principal or device in the group is not an enabled Member: it widens no reach.
    outsider = "f0000000-0000-0000-0000-000000000001"
    b = payload(GROUP_HELD, [RG1], [{"value": [{"@odata.type": "#microsoft.graph.servicePrincipal", "id": outsider},
                                                {"@odata.type": "#microsoft.graph.user", "id": U[3]}]}])
    out = COVERAGE.transform(copy.deepcopy(b))["transformedResponse"]
    assert out["remoteAccessPoliciesMembersOutside"] == {"membersTotal": 6, "outsideCount": 2}
    assert USERS_MFA.transform(copy.deepcopy(b))["transformedResponse"]["membersOutsideCount"] == 2


def test_role_group_reads_change_nothing_without_a_role_scoped_policy():
    # No MFA policy includes a role: roleGroups/roleGroupMembers are ignored, the verdict is what it was.
    b = payload(GROUP_HELD, [RG1], [transitive(U[3], U[4])])
    b["conditionalAccessPolicies"]["value"] = [policy("MFA Staff", include_groups=[G_STAFF])]
    bare = copy.deepcopy(b)
    del bare["roleGroups"], bare["roleGroupMembers"]
    assert verdicts(b) == verdicts(bare)


PER_USER = {"value": [{"id": i, "perUserMfaState": "enforced"} for i in U[3:]]}


def test_whole_role_group_read_lets_per_user_mfa_pass_the_members_outside_the_policies():
    # U[0..2] are covered by the staff-group policy; U[3], U[4] reach the admin policy's role through RG1 (read whole);
    # U[5] is outside every policy but has per-user MFA enforced. Every enabled member is covered by policy or per-user
    # MFA: True, on the policy-group read and the per-user list, never on the role-group read alone.
    b = payload(GROUP_HELD, [RG1], [transitive(U[3], U[4])], perUserMfaStates=copy.deepcopy(PER_USER))
    out = USERS_MFA.transform(copy.deepcopy(b))["transformedResponse"]
    assert out["isMFAEnforcedForUsers"] is True
    assert out["perUserMfaCovered"] == 3
    # Without the role-group read the group holder is unresolved and the same input stays not evaluated.
    bare = copy.deepcopy(b)
    del bare["roleGroups"], bare["roleGroupMembers"]
    assert USERS_MFA.transform(bare)["transformedResponse"]["isMFAEnforcedForUsers"] is None
    # Without the per-user list the whole role-group read gives no pass.
    no_per_user = copy.deepcopy(b)
    del no_per_user["perUserMfaStates"]
    assert USERS_MFA.transform(no_per_user)["transformedResponse"]["isMFAEnforcedForUsers"] is not True


def test_role_group_item_errors_do_not_discard_the_per_user_mfa_read():
    # One role-group item error (continueOnItemError) must not void the per-user list: it is another step's fan-out.
    per_user = {"value": [{"id": i, "perUserMfaState": "disabled"} for i in U[4:]]}
    stats = {"roleGroupMembers": {"itemErrors": 1, "iterateTruncated": False},
             "groupMembers": {"itemErrors": 0, "iterateTruncated": False}, "perUserMfaStates": {"itemErrors": 0, "iterateTruncated": False}}
    b = payload(roles((U[3], "user")), [RG1], [{"error": True, "statusCode": 404, "item": RG1}],
                iterateStats=stats, itemErrors=1, perUserMfaStates=per_user)
    out = USERS_MFA.transform(copy.deepcopy(b))["transformedResponse"]
    assert out["isMFAEnforcedForUsers"] is False
    assert "membersOutsideUndecided" not in out
    # The per-user fan-out's own item errors still discard it.
    b["iterateStats"]["perUserMfaStates"] = {"itemErrors": 1, "iterateTruncated": False}
    assert USERS_MFA.transform(copy.deepcopy(b))["transformedResponse"]["isMFAEnforcedForUsers"] is None


# --- a role held by a partner tenant's group (delegated admin) -------------------------------------------------------
# The assignment carries principalOrganizationId; a partner's group comes back as a typed stub whose member read is a
# 404 handed back as data. Its members are partner accounts, never this tenant's members: it reaches none of them.
TENANT = "a0000000-0000-0000-0000-000000000001"
PARTNER = "a0000000-0000-0000-0000-000000000002"
PG = "e0000000-0000-0000-0000-0000000000aa"  # the partner's group
NOT_FOUND = {"error": {"code": "Request_ResourceNotFound", "message": "Resource does not exist."}}


def org_roles(*holders):
    """holders: (principal id, @odata.type suffix, principalOrganizationId or None); every one Global Administrator."""
    body = roles(*[(pid, kind) for pid, kind, _ in holders])
    for item, (_, _, org) in zip(body["value"], holders):
        if org is not None:
            item["principalOrganizationId"] = org
    return body


def fail_text(b):
    users = USERS_MFA.transform(copy.deepcopy(b))
    cov = COVERAGE.transform(copy.deepcopy(b))
    reasons = users["additionalInfo"]["evaluation"]["failReasons"] + cov["additionalInfo"]["evaluation"]["failReasons"]
    return " ".join(reasons), users, cov


@pytest.mark.parametrize("role_groups,role_members", [(None, None), ([PG], [NOT_FOUND])], ids=["no-read", "404"])
def test_partner_group_reaches_nobody_so_the_members_left_outside_fail(role_groups, role_members):
    # U[3] holds the role directly; the partner's group holds it too. U[4], U[5] are in no MFA policy: a gap of 2.
    b = payload(org_roles((U[3], "user", TENANT), (PG, "group", PARTNER)), role_groups, role_members)
    assert verdicts(b) == (False, False, False)
    text, users, cov = fail_text(b)
    assert users["transformedResponse"]["membersOutsideCount"] == 2
    assert users["transformedResponse"]["partnerRoleGroups"] == 1
    assert cov["transformedResponse"]["remoteAccessPoliciesMembersOutside"] == {
        "membersTotal": 6, "outsideCount": 2, "partnerRoleGroups": 1}
    assert text.count("1 role-holding group belongs to another tenant (delegated admin) and covers none of this "
                      "tenant's members") == 3


@pytest.mark.parametrize("holders", [
    ((U[3], "user", TENANT), (U[4], "user", PARTNER), (PG, "group", PARTNER)),  # user holders disagree
    ((U[3], "user", TENANT), (U[4], "user", None), (PG, "group", PARTNER)),     # a user holder with no org id
    ((PG, "group", PARTNER),),                                                  # no user holder at all
    ((U[3], "user", TENANT), (PG, "group", None)),                              # the group has no org id
    ((U[3], "user", TENANT), (PG, "group", "")),
], ids=["users-disagree", "user-org-missing", "no-user-holder", "group-org-missing", "group-org-empty"])
def test_tenant_or_group_org_unknown_keeps_the_partner_group_unresolved(holders):
    assert verdicts(payload(org_roles(*holders), [PG], [NOT_FOUND])) == (None, None, None)


def test_partner_group_and_local_group_read_whole_decide():
    b = payload(org_roles((U[3], "user", TENANT), (PG, "group", PARTNER), (RG1, "group", TENANT)),
                [PG, RG1], [NOT_FOUND, transitive(U[4])])
    assert verdicts(b) == (False, False, False)
    assert USERS_MFA.transform(copy.deepcopy(b))["transformedResponse"]["membersOutsideCount"] == 1


def test_partner_group_does_not_resolve_a_local_group_not_read():
    b = payload(org_roles((U[3], "user", TENANT), (PG, "group", PARTNER), (RG1, "group", TENANT)),
                [PG, RG1], [NOT_FOUND, NOT_FOUND])
    assert verdicts(b) == (None, None, None)


def test_partner_rule_alone_never_passes():
    # Everyone outside the staff group holds the role directly: nobody is outside, and setting the partner's group
    # aside gives no True by itself (a role-scoped policy never counts toward a pass); it decides as if the group were
    # absent. A True needs the per-user MFA list as well: test_partner_group_set_aside_lets_per_user_mfa_pass.
    holders = [(U[3], "user", TENANT), (U[4], "user", TENANT), (U[5], "user", TENANT)]
    b = payload(org_roles(*(holders + [(PG, "group", PARTNER)])), [PG], [NOT_FOUND])
    assert True not in verdicts(b)
    assert verdicts(b) == verdicts(payload(org_roles(*holders))) == (None, None, None)
    # Nor with the partner's group and a gap and no per-user list: the only verdict it can unlock then is False.
    for left in ([(U[3], "user", TENANT)], [(U[3], "user", TENANT), (U[4], "user", TENANT)]):
        assert True not in verdicts(payload(org_roles(*(left + [(PG, "group", PARTNER)])), [PG], [NOT_FOUND]))


def test_partner_group_set_aside_lets_per_user_mfa_pass():
    # U[3] holds the role directly, the partner's group holds it too; U[4], U[5] are in no policy but have per-user MFA
    # enforced. Workforce is inside the policy-group reach or the per-user list, so the True is evidence-backed: it
    # rests on those two reads, not on the partner rule. Without the per-user list the same input is a False.
    b = payload(org_roles((U[3], "user", TENANT), (PG, "group", PARTNER)), [PG], [NOT_FOUND],
                perUserMfaStates=copy.deepcopy(PER_USER))
    out = USERS_MFA.transform(copy.deepcopy(b))["transformedResponse"]
    assert out["isMFAEnforcedForUsers"] is True
    assert out["perUserMfaCovered"] == 3
    del b["perUserMfaStates"]
    assert USERS_MFA.transform(b)["transformedResponse"]["isMFAEnforcedForUsers"] is False


# --- the tenant is derived only from holders that cannot be foreign (enabled Member users, service principals) --------
GUEST = "b0000000-0000-0000-0000-0000000000f1"  # a B2B guest: not in the workforce, its org id may be its home tenant
SP = "c0000000-0000-0000-0000-000000000001"


def test_guest_only_user_holders_do_not_set_the_tenant():
    # The only user holder is a guest from a partner; a local group (the tenant's own) holds U[3..5] and is read whole.
    # The guest's org id must not be taken for the tenant (that would set the local group aside and fail U[3..5]).
    b = payload(org_roles((GUEST, "user", PARTNER), (RG1, "group", TENANT)), [RG1], [transitive(*U[3:])])
    assert verdicts(b) == (None, None, None)


@pytest.mark.parametrize("holders", [
    ((SP, "serviceprincipal", TENANT), (PG, "group", PARTNER)),                            # service principal only
    ((GUEST, "user", PARTNER), (U[3], "user", TENANT), (PG, "group", PARTNER)),            # guest beside a member
    ((GUEST, "user", PARTNER), (SP, "serviceprincipal", TENANT), (PG, "group", PARTNER)),  # guest beside a service principal
], ids=["service-principal-only", "member-and-guest", "service-principal-and-guest"])
def test_tenant_from_member_users_or_service_principals_sets_the_partner_group_aside(holders):
    assert verdicts(payload(org_roles(*holders), [PG], [NOT_FOUND])) == (False, False, False)
