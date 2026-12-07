"""legacyAuthBlocked (legacyauthblocked.py): an All-users legacy-auth block that excludes groups is judged from group
membership when the workflow supplies it (workforceUsers, caPolicyGroups, groupMembers; the shapes and rules of
ismfaenforcedforusers.py).

- an excluded group whose enabled members another blocking policy reaches: True;
- members outside every block within break-glass (at most 2 accounts): True, named;
- members outside beyond break-glass: False, named (capped at 20);
- a member read that is refused, partial, truncated or unpaired: not evaluated;
- no membership keys at all (a definition that does not read membership): unchanged, not evaluated.

Synthetic estate only (public repo): zero-filled made-up object ids, no customer data. Every case also runs in the
Token-Service sandbox replica.
"""
import copy
import importlib.util
import json
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
KEY = "legacyAuthBlocked"

U = ["a0000000-0000-0000-0000-%012d" % i for i in range(1, 41)]  # 40 enabled members
GUEST = "a1000000-0000-0000-0000-000000000001"
DISABLED = "a2000000-0000-0000-0000-000000000001"
G1 = "c0000000-0000-0000-0000-000000000001"
G2 = "c0000000-0000-0000-0000-000000000002"
G3 = "c0000000-0000-0000-0000-000000000003"
ROLE = "d0000000-0000-0000-0000-000000000001"


def _loaders():
    def plain():
        spec = importlib.util.spec_from_file_location("legacy_membership", HERE / "legacyauthblocked.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.transform

    def sandbox():
        spec = importlib.util.spec_from_file_location("legacy_membership_box", ROOT / "tools" / "restricted_sandbox.py")
        box = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(box)
        return box.load((HERE / "legacyauthblocked.py").read_text(), "<transformation>")["transform"]

    out = [pytest.param(plain, id="plain")]
    try:
        import RestrictedPython  # noqa: F401
        out.append(pytest.param(sandbox, id="sandbox"))
    except ImportError:  # CI installs RestrictedPython from requirements-test.txt
        pass
    return out


@pytest.fixture(params=_loaders(), scope="module")
def legacy(request):
    return request.param()


def block(name="Block legacy authentication", include_users=("All",), include_groups=(), include_roles=(),
          exclude_users=(), exclude_groups=(), exclude_roles=()):
    return {
        "id": "f0000000-0000-0000-0000-000000000001",
        "displayName": name,
        "state": "enabled",
        "conditions": {
            "clientAppTypes": ["exchangeActiveSync", "other"],
            "users": {"includeUsers": list(include_users), "includeGroups": list(include_groups),
                      "includeRoles": list(include_roles), "excludeUsers": list(exclude_users),
                      "excludeGroups": list(exclude_groups), "excludeRoles": list(exclude_roles)},
        },
        "grantControls": {"operator": "OR", "builtInControls": ["block"]},
    }


def workforce(ids=None):
    items = [{"id": i, "accountEnabled": True, "userType": "Member"} for i in (U[:16] if ids is None else ids)]
    items.append({"id": GUEST, "accountEnabled": True, "userType": "Guest"})
    items.append({"id": DISABLED, "accountEnabled": False, "userType": None})
    return {"value": items}


def members(ids):
    return {"@odata.count": len(ids), "value": [{"id": i} for i in ids]}


def body(policies, groups=None, workforce_body=None, keyed=False, **extra):
    """The merged body of the legacyAuthBlocked workflow: the policy list at the top (as the one-step workflow
    returned it), the membership reads under their keys. groups: [(group id, member ids or a raw body)]."""
    b = {"conditionalAccessPolicies": {"value": list(policies)}} if keyed else {"value": list(policies)}
    if groups is not None:
        b["workforceUsers"] = workforce() if workforce_body is None else workforce_body
        b["caPolicyGroups"] = {"groupIds": [{"id": g} for g, _ in groups]}
        b["groupMembers"] = [m if isinstance(m, dict) else members(m) for _, m in groups]
    b.update(extra)
    return b


def run(transform, b):
    out = transform(copy.deepcopy(b))
    return out["transformedResponse"][KEY], out


def text(out, kind):
    if kind == "errors":
        return " ".join(out["additionalInfo"]["dataCollection"]["errors"])
    return " ".join(out["additionalInfo"]["evaluation"][kind])


def assert_not_evaluated(out):
    assert out["transformedResponse"][KEY] is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"
    assert out["additionalInfo"]["evaluation"]["failReasons"] == []


# Two excluded groups and a named account on one All-users block: not evaluated without membership.
TWO_GROUPS_ONE_ACCOUNT = [block(exclude_groups=[G1, G2], exclude_users=[U[10]])]
TWO_GROUPS = [(G1, U[0:5]), (G2, U[5:10])]


# --- excluded group, members covered by another block: True -------------------------------------------------------

def test_excluded_group_whose_members_another_block_includes_passes(legacy):
    policies = [block("All but G1", exclude_groups=[G1]), block("G2 only", include_users=(), include_groups=[G2])]
    value, out = run(legacy, body(policies, [(G1, U[0:5]), (G2, U[0:6])]))
    assert value is True
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert out["transformedResponse"]["membersTotal"] == 16
    assert out["transformedResponse"]["breakGlassMembers"] == 0
    reason = text(out, "passReasons")
    assert "for all 16 enabled member accounts (group membership read)" in reason
    assert "group:" + G1 in reason


def test_two_all_users_blocks_excluding_different_groups_cover_each_other(legacy):
    # The id rule cannot credit them (a member of both groups would be outside both); membership shows no one is.
    policies = [block("All but G1", exclude_groups=[G1]), block("All but G2", exclude_groups=[G2])]
    assert run(legacy, body(policies))[0] is None
    value, out = run(legacy, body(policies, [(G1, U[0:5]), (G2, U[5:10])]))
    assert value is True


def test_member_of_both_excluded_groups_is_outside_both_blocks(legacy):
    policies = [block("All but G1", exclude_groups=[G1]), block("All but G2", exclude_groups=[G2])]
    shared = U[0:3]
    value, out = run(legacy, body(policies, [(G1, shared + U[3:6]), (G2, shared + U[6:9])]))
    assert value is False
    assert "3 of 16 enabled member accounts outside every block" in text(out, "failReasons")
    for uid in shared:
        assert "user:" + uid + " (in excluded group:" + G1 + ", group:" + G2 + ")" in text(out, "failReasons")


def test_keyed_policy_list_reads_the_same(legacy):
    policies = [block("All but G1", exclude_groups=[G1]), block("G2 only", include_users=(), include_groups=[G2])]
    value, _ = run(legacy, body(policies, [(G1, U[0:5]), (G2, U[0:5])], keyed=True))
    assert value is True


def typed(ids, guests=(), disabled=()):
    """A member list whose items carry accountEnabled and userType (the read's $select=id,accountEnabled,userType)."""
    items = [{"id": i, "accountEnabled": True, "userType": "Member"} for i in ids]
    items += [{"id": i, "accountEnabled": True, "userType": "Guest"} for i in guests]
    items += [{"id": i, "accountEnabled": False, "userType": "Member"} for i in disabled]
    return {"@odata.count": len(items), "value": items}


def test_unreached_account_of_unknown_type_in_an_excluded_group_stops_a_true(legacy):
    # An id-only member list cannot tell a guest from a disabled account: an account outside every block may sign in.
    policies = [block("All but G1", exclude_groups=[G1]), block("G2 only", include_users=(), include_groups=[G2])]
    value, out = run(legacy, body(policies, [(G1, U[0:5] + [GUEST, DISABLED]), (G2, U[0:5])]))
    assert value is None
    assert_not_evaluated(out)
    assert "2 account(s) in an excluded group are not enabled members" in text(out, "errors")


def test_guest_in_an_excluded_group_outside_every_block_stops_a_true(legacy):
    policies = [block("All but G1", exclude_groups=[G1]), block("G2 only", include_users=(), include_groups=[G2])]
    value, out = run(legacy, body(policies, [(G1, typed(U[0:5], guests=[GUEST])), (G2, U[0:5])]))
    assert value is None
    assert_not_evaluated(out)
    assert "1 account(s) in an excluded group are not enabled members" in text(out, "errors")


def test_disabled_members_of_an_excluded_group_do_not_stop_a_true(legacy):
    policies = [block("All but G1", exclude_groups=[G1]), block("G2 only", include_users=(), include_groups=[G2])]
    value, _ = run(legacy, body(policies, [(G1, typed(U[0:5], disabled=[DISABLED])), (G2, U[0:5])]))
    assert value is True


def test_guest_in_an_excluded_group_reached_by_another_block_passes(legacy):
    policies = [block("All but G1", exclude_groups=[G1]), block("G2 only", include_users=(), include_groups=[G2])]
    value, _ = run(legacy, body(policies, [(G1, typed(U[0:5], guests=[GUEST])), (G2, U[0:5] + [GUEST])]))
    assert value is True


def test_guest_in_an_excluded_group_reached_by_another_all_users_block_passes(legacy):
    policies = [block("All but G1", exclude_groups=[G1]), block("All but G2", exclude_groups=[G2])]
    value, _ = run(legacy, body(policies, [(G1, typed(U[0:5], guests=[GUEST])), (G2, U[5:10])]))
    assert value is True


def test_guest_left_out_by_a_block_that_excludes_guests_stops_a_true(legacy):
    policies = [block("All but G1", exclude_groups=[G1]),
                block("All but G2 and guests", exclude_groups=[G2], exclude_users=["GuestsOrExternalUsers"])]
    value, out = run(legacy, body(policies, [(G1, typed(U[0:5], guests=[GUEST])), (G2, U[5:10])]))
    assert value is None
    assert_not_evaluated(out)


# --- members outside within break-glass: True ----------------------------------------------------------------------

def test_members_outside_within_break_glass_pass_and_are_named(legacy):
    # G1 holds two accounts (break-glass size); G2's members are reached by another block.
    policies = [block("All but G1 and G2", exclude_groups=[G1, G2]),
                block("G3 only", include_users=(), include_groups=[G3])]
    value, out = run(legacy, body(policies, [(G1, U[0:2]), (G2, U[2:8]), (G3, U[2:8])]))
    assert value is True
    assert out["transformedResponse"]["breakGlassMembers"] == 2
    reason = text(out, "passReasons")
    assert "except 2 break-glass account(s) (at most 2)" in reason
    assert "user:" + U[0] in reason and "user:" + U[1] in reason
    assert out["additionalInfo"]["evaluation"]["recommendations"]


def test_named_account_plus_covered_group_within_break_glass_passes(legacy):
    policies = [block("All but G1 and one", exclude_groups=[G1], exclude_users=[U[12]]),
                block("G2 only", include_users=(), include_groups=[G2])]
    value, out = run(legacy, body(policies, [(G1, U[0:5]), (G2, U[0:5])]))
    assert value is True
    assert out["transformedResponse"]["breakGlassMembers"] == 1


# --- members outside beyond break-glass: False, named ---------------------------------------------------------------

def test_two_groups_and_a_named_account_outside_fail_and_name_members(legacy):
    value, out = run(legacy, body(TWO_GROUPS_ONE_ACCOUNT, TWO_GROUPS))
    assert value is False
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    reason = text(out, "failReasons")
    # The one account excluded by name is break-glass (at most 2) and is not counted, as in ismfaenforcedforusers.py.
    assert "leave 10 of 16 enabled member accounts outside every block" in reason
    assert "user:" + U[0] + " (in excluded group:" + G1 + ")" in reason
    assert "user:" + U[5] + " (in excluded group:" + G2 + ")" in reason
    assert "user:" + U[10] not in reason
    assert out["transformedResponse"]["membersOutsideCount"] == 10
    summary = out["additionalInfo"]["transformation"]["inputSummary"]
    assert summary["membersOutsideIds"] == sorted(U[0:10])
    assert summary["membersTotal"] == 16


def test_more_than_break_glass_named_accounts_are_counted_with_the_group(legacy):
    policies = [block(exclude_groups=[G1, G2], exclude_users=U[10:13])]
    value, out = run(legacy, body(policies, TWO_GROUPS))
    assert value is False
    reason = text(out, "failReasons")
    assert "leave 13 of 16" in reason
    assert "user:" + U[10] + " (excluded by name)" in reason


def test_named_members_outside_are_capped_at_twenty(legacy):
    policies = [block(exclude_groups=[G1])]
    value, out = run(legacy, body(policies, [(G1, U[0:25])], workforce_body=workforce(U[0:30])))
    assert value is False
    reason = text(out, "failReasons")
    assert reason.count("user:") == 20
    assert "and 5 more" in reason
    assert len(out["additionalInfo"]["transformation"]["inputSummary"]["membersOutsideIds"]) == 20


def test_one_excluded_group_larger_than_break_glass_is_not_break_glass(legacy):
    # The id rule allows one group outside; read whole and holding more than 2 accounts it is not break-glass
    # (GROUP_SIZE_REASON in ismfaenforcedforusers.py).
    policies = [block(exclude_groups=[G1])]
    assert run(legacy, body(policies))[0] is True
    value, out = run(legacy, body(policies, [(G1, U[0:5])]))
    assert value is False
    assert "5 of 16" in text(out, "failReasons")


def test_one_excluded_group_within_break_glass_still_passes(legacy):
    policies = [block(exclude_groups=[G1])]
    value, out = run(legacy, body(policies, [(G1, U[0:2])]))
    assert value is True
    assert "membersTotal" not in out["transformedResponse"]  # the id rule decided; membership was not needed


def test_three_named_accounts_outside_fail_with_membership(legacy):
    policies = [block(exclude_users=U[0:3])]
    assert run(legacy, body(policies))[0] is None
    value, out = run(legacy, body(policies, []))
    assert value is False
    assert "3 of 16" in text(out, "failReasons")


# --- partial, refused or unpaired reads: not evaluated ---------------------------------------------------------------

REFUSED = {"vendorErrorAsResponse": {"status": "403", "code": "Authorization_RequestDenied"}}


@pytest.mark.parametrize("case", [
    "refused", "next_link", "truncated_page", "count_disagrees", "item_without_id", "unpaired", "duplicate_group",
    "iterate_item_errors", "iterate_truncated", "workflow_item_errors", "workforce_refused", "workforce_paged",
    "workforce_step_error", "workforce_empty",
])
def test_partial_or_refused_membership_is_not_evaluated(legacy, case):
    groups = [list(g) for g in TWO_GROUPS]
    extra = {}
    workforce_body = None
    if case == "refused":
        groups[0][1] = REFUSED
    elif case == "next_link":
        groups[0][1] = dict(members(U[0:5]), **{"@odata.nextLink": "https://graph.example/next"})
    elif case == "truncated_page":
        groups[0][1] = dict(members(U[0:5]), paginationTruncated=True)
    elif case == "count_disagrees":
        groups[0][1] = dict(members(U[0:5]), **{"@odata.count": 9})
    elif case == "item_without_id":
        groups[0][1] = {"value": [{"id": U[0]}, {"displayName": "no id"}]}
    elif case == "duplicate_group":
        groups.append([G1, U[0:5]])
    elif case == "iterate_item_errors":
        extra = {"iterateStats": {"groupMembers": {"itemsTotal": 2, "itemsProcessed": 2, "itemErrors": 1}}}
    elif case == "iterate_truncated":
        extra = {"iterateStats": {"groupMembers": {"iterateTruncated": True}}}
    elif case == "workflow_item_errors":
        extra = {"itemErrors": 1}
    elif case == "workforce_refused":
        workforce_body = REFUSED
    elif case == "workforce_paged":
        workforce_body = dict(workforce(), **{"@odata.nextLink": "https://graph.example/next"})
    elif case == "workforce_step_error":
        workforce_body = {"stepError": True, "statusCode": 403}
    elif case == "workforce_empty":
        workforce_body = {"value": []}
    b = body(TWO_GROUPS_ONE_ACCOUNT, [tuple(g) for g in groups], workforce_body=workforce_body, **extra)
    if case == "unpaired":
        b["groupMembers"] = b["groupMembers"][:1]
    value, out = run(legacy, b)
    assert_not_evaluated(out)
    errors = text(out, "errors")
    assert "coverage of all users cannot be confirmed" in errors
    assert "group membership was read, but" in errors
    if case == "refused":
        assert "refused 1 group member read(s) (403)" in errors
    if case.startswith("iterate") or case == "workflow_item_errors":
        assert "item errors or were truncated" in errors


def test_partial_policy_list_with_members_outside_is_not_evaluated(legacy):
    b = body(TWO_GROUPS_ONE_ACCOUNT, TWO_GROUPS, **{"@odata.nextLink": "https://graph.example/next"})
    value, out = run(legacy, b)
    assert_not_evaluated(out)
    assert "the Conditional Access policy list is partial" in text(out, "errors")


def test_unread_included_group_keeps_members_outside_undecided(legacy):
    # G3's members may include the members counted as outside: no False without its list.
    policies = TWO_GROUPS_ONE_ACCOUNT + [block("G3 only", include_users=(), include_groups=[G3])]
    value, out = run(legacy, body(policies, TWO_GROUPS + [(G3, REFUSED)]))
    assert_not_evaluated(out)


def test_included_role_keeps_members_outside_undecided(legacy):
    policies = TWO_GROUPS_ONE_ACCOUNT + [block("Role only", include_users=(), include_roles=[ROLE])]
    value, out = run(legacy, body(policies, TWO_GROUPS))
    assert_not_evaluated(out)
    assert "directory role whose holders are not read" in text(out, "errors")


def test_excluded_role_never_passes_from_membership(legacy):
    policies = [block("All but G1 and a role", exclude_groups=[G1], exclude_roles=[ROLE]),
                block("G2 only", include_users=(), include_groups=[G2])]
    value, out = run(legacy, body(policies, [(G1, U[0:5]), (G2, U[0:5])]))
    assert_not_evaluated(out)
    assert "excludes a directory role" in text(out, "errors")


def test_guests_excluded_stays_not_evaluated_when_members_are_covered(legacy):
    p = block("All but G1 and guests", exclude_groups=[G1], exclude_users=["GuestsOrExternalUsers"])
    value, out = run(legacy, body([p, block("G2 only", include_users=(), include_groups=[G2])],
                                  [(G1, U[0:5]), (G2, U[0:5])]))
    assert_not_evaluated(out)
    assert "guests or external users" in text(out, "errors")


def test_unread_excluded_group_never_passes(legacy):
    policies = [block("All but G1 and G2", exclude_groups=[G1, G2]),
                block("G3 only", include_users=(), include_groups=[G3])]
    value, out = run(legacy, body(policies, [(G1, U[0:5]), (G3, U[0:5])]))  # G2 not in the fan-out (cap)
    assert_not_evaluated(out)
    assert "member list of an excluded group was not read whole" in text(out, "errors")


def test_unread_excluded_group_does_not_matter_when_another_block_reaches_everyone(legacy):
    policies = [block("All but G1 and G2", exclude_groups=[G1, G2]),
                block("G3 only", include_users=(), include_groups=[G3])]
    value, _ = run(legacy, body(policies, [(G1, U[0:5]), (G3, U[0:16])]))  # G2 not read; G3 holds every member
    assert value is True


# --- no membership data: unchanged -----------------------------------------------------------------------------------

def test_without_membership_keys_the_output_is_unchanged(legacy):
    value, out = run(legacy, body(TWO_GROUPS_ONE_ACCOUNT))
    assert_not_evaluated(out)
    errors = text(out, "errors")
    assert ("but coverage of all users cannot be confirmed: the block leaves 2 group(s) and named accounts "
            "(break-glass is at most 2 accounts or 1 group) outside every blocking policy; named: ") in errors
    assert "group membership" not in errors
    assert "membersTotal" not in out["transformedResponse"]


def test_without_membership_keys_a_block_on_named_accounts_still_fails(legacy):
    value, out = run(legacy, body([block(include_users=[U[0]])]))
    assert value is False
    assert "named accounts only" in text(out, "failReasons")


def test_membership_does_not_touch_a_block_scoped_to_groups(legacy):
    # Out of scope: a block that does not include All users is not judged from membership.
    policies = [block("G1 only", include_users=(), include_groups=[G1])]
    value, out = run(legacy, body(policies, [(G1, U[0:16])]))
    assert_not_evaluated(out)
    assert "group membership" not in text(out, "errors")


def test_string_input_reads_the_same(legacy):
    value, _ = run(legacy, json.dumps(body(TWO_GROUPS_ONE_ACCOUNT, TWO_GROUPS)))
    assert value is False
