"""isMFAEnforcedForUsers when no method that targets members is enabled while the methods policy is still migrating.

Rule 3b (J.J., 3 and 5 Oct 2026): nothing member-targeted enabled (nothing at all, or Email one-time passcode with an
empty includeTargets list, which reaches B2B guests only) is not evidence either way, so the key reads not evaluated.
While policyMigrationState is preMigration or migrationInProgress that empty list is explained by the migration: the
legacy per-user MFA and SSPR policies still decide which methods members can use. The value stays None and the
reason names the state, in the same words as the migrating weak-method case (3c). Once the state is
migrationComplete, or the policy carries no state, the 3b reason is unchanged. Synthetic bodies only.
"""
import copy
import importlib.util
import re
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


USERS = load(HERE / "ismfaenforcedforusers.py", "entra_users_guest_only_migration")
KEY = "isMFAEnforcedForUsers"
LEGACY_STATES = ["preMigration", "migrationInProgress", "MigrationInProgress"]
# The wording a reader routes on: "policyMigrationState: <state>" (same as the 3c reason).
STATE_TEXT = re.compile(r"policyMigrationState(?: is|:)\s*(?:preMigration|migrationInProgress)", re.I)

GUEST_EMAIL = {"id": "Email", "state": "enabled", "includeTargets": [], "allowExternalIdToUseEmailOtp": "enabled"}
ALL_USERS_MFA = {"displayName": "Require MFA for everyone", "state": "enabled",
                 "grantControls": {"builtInControls": ["mfa"], "operator": "OR"},
                 "conditions": {"users": {"includeUsers": ["All"], "excludeUsers": [], "includeGroups": [],
                                          "excludeGroups": [], "includeRoles": [], "excludeRoles": []},
                                "applications": {"includeApplications": ["All"], "excludeApplications": []},
                                "clientAppTypes": ["all"]}}
GROUP_MFA = {"displayName": "Require MFA for staff", "state": "enabled",
             "grantControls": {"builtInControls": ["mfa"], "operator": "OR"},
             "conditions": {"users": {"includeUsers": [], "excludeUsers": [],
                                      "includeGroups": ["00000000-0000-4000-8000-0000000000a1"],
                                      "excludeGroups": [], "includeRoles": [], "excludeRoles": []},
                            "applications": {"includeApplications": ["All"], "excludeApplications": []},
                            "clientAppTypes": ["all"]}}


def body(state, guest=True, ca=(ALL_USERS_MFA,)):
    ids = ["MicrosoftAuthenticator", "Fido2", "SoftwareOath", "TemporaryAccessPass", "Sms", "Voice"]
    configs = [{"id": i, "state": "disabled", "includeTargets": [{"targetType": "group", "id": "all_users"}]}
               for i in ids]
    configs.append(copy.deepcopy(GUEST_EMAIL) if guest else {"id": "Email", "state": "disabled", "includeTargets": []})
    policy = {"id": "authenticationMethodsPolicy", "authenticationMethodConfigurations": configs}
    if state is not None:
        policy["policyMigrationState"] = state
    return {"authMethodsPolicy": policy, "conditionalAccessPolicies": {"value": [copy.deepcopy(p) for p in ca]}}


def run(b):
    return USERS.transform(copy.deepcopy(b))


def reason(out):
    return out["additionalInfo"]["dataCollection"]["errors"][0]


@pytest.mark.parametrize("state", LEGACY_STATES)
@pytest.mark.parametrize("ca", [(ALL_USERS_MFA,), (GROUP_MFA,), ()], ids=["all-users", "group", "no-policy"])
@pytest.mark.parametrize("guest", [True, False], ids=["guest-email", "nothing"])
def test_migrating_policy_with_no_member_method_names_the_state(state, ca, guest):
    out = run(body(state, guest=guest, ca=ca))
    assert out["transformedResponse"][KEY] is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"
    text = reason(out)
    assert STATE_TEXT.search(text)
    assert "legacy per-user MFA and SSPR" in text
    assert ("B2B guests only" in text) is guest
    assert out["transformedResponse"]["guestOnlyEmail"] is guest


@pytest.mark.parametrize("state", ["migrationComplete", "MIGRATIONCOMPLETE", None])
def test_complete_or_unreported_state_keeps_the_3b_reason(state):
    out = run(body(state))
    assert out["transformedResponse"][KEY] is None
    text = reason(out)
    assert text.startswith("No authentication method that targets members is enabled")
    assert "policyMigrationState" not in text


def test_unrecognised_state_is_treated_as_not_complete_and_bounded():
    out = run(body("x" * 500))
    assert out["transformedResponse"][KEY] is None
    assert "policyMigrationState: " + "x" * 40 + ")" in reason(out)
    assert len(reason(out)) < 400


def test_a_member_method_still_reaches_the_existing_verdicts():
    # Sms targets members: not rule 3b. With an all-users MFA policy and a migrating list, 3c (not evaluated);
    # with no policy, False as before.
    migrating = body("migrationInProgress")
    for config in migrating["authMethodsPolicy"]["authenticationMethodConfigurations"]:
        if config["id"] == "Sms":
            config["state"] = "enabled"
    assert run(migrating)["transformedResponse"][KEY] is None
    migrating["conditionalAccessPolicies"]["value"] = []
    assert run(migrating)["transformedResponse"][KEY] is False


def test_a_strong_member_method_still_passes():
    b = body("migrationInProgress")
    for config in b["authMethodsPolicy"]["authenticationMethodConfigurations"]:
        if config["id"] == "MicrosoftAuthenticator":
            config["state"] = "enabled"
    assert run(b)["transformedResponse"][KEY] is True


@pytest.mark.parametrize("state", ["preMigration", "migrationInProgress"])
def test_same_reason_in_the_production_sandbox(state):
    pytest.importorskip("RestrictedPython")
    spec = importlib.util.spec_from_file_location("restricted_sandbox_guest_only", ROOT / "tools" / "restricted_sandbox.py")
    sandbox = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sandbox)
    transform = sandbox.load((HERE / "ismfaenforcedforusers.py").read_text(), "<transformation>")["transform"]
    out = transform(copy.deepcopy(body(state)))
    assert out["transformedResponse"][KEY] is None
    assert STATE_TEXT.search(out["additionalInfo"]["dataCollection"]["errors"][0])
