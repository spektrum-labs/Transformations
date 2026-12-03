"""Grip Security (IAM): GET /public/saas and GET /public/users answer with bare JSON lists.

Bodies are SYNTHETIC, following the field names seen on a live tenant (gripData.sanctionTag, gripData.mfaStatus,
gripData.numberOfUsers, gripData.numberOfSaas, gripData.SSOPercentage, gripData.activity.platformsActivity[].status).
Every count and percentage key fails closed: a body that proves nothing, a partial or unreported read, or a record the
transform cannot read comes back as None with dataCollection.status "error". No customer data.
"""
import copy
import importlib.util
import pathlib

import pytest

HERE = pathlib.Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location("grip_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OUT_KEY = {"confirmedlicensepurchased": "apps", "unsanctionedsaasappcount": "apps", "saasmfacoveragepercentage": "apps",
           "offboardeduserswithsaasaccesscount": "users", "saasssocoveragepercentage": "users"}


def paged(output_key, body, truncated=False):
    """The shape a reportPagination workflow step hands Token-Service: the list under output.key plus paginationStats."""
    return {output_key: body, "paginationStats": {output_key: {"paginationTruncated": truncated}}}


def run(name, body):
    """Run a transform; a bare list is wrapped the way the workflow step delivers it (complete)."""
    if isinstance(body, list):
        body = paged(OUT_KEY[name], body)
    return load(name).transform(copy.deepcopy(body))


def run_raw(name, body):
    return load(name).transform(copy.deepcopy(body))


def value(out, name):
    return out["transformedResponse"][KEYS[name]]


def not_measured(out, name):
    return value(out, name) is None and out["additionalInfo"]["dataCollection"]["status"] == "error"


def app(name, tag="sanctioned", users=3, mfa="Enabled"):
    return {"id": name, "name": name, "url": name + ".example", "gripData": {"sanctionTag": tag, "numberOfUsers": users, "mfaStatus": mfa, "riskScore": 40}}


def user(mail, statuses=("Onboarded",), saas=4, sso=75):
    return {"id": mail, "mail": mail, "type": "User", "gripData": {"numberOfSaas": saas, "SSOPercentage": sso,
            "activity": {"platformsActivity": [{"platform": "o365", "status": s} for s in statuses], "hasActiveMailbox": True}}}


APPS = [app("a"), app("b", "unsanctioned", 1, "Not Enabled"), app("c", "new", 2, "Unknown"), app("d", "unsanctioned", 0, "Partial")]
USERS = [user("u1"), user("u2", ("Offboarded",), 5, 50), user("u3", ("Offboarded", "Onboarded"), 2, 100), user("u4", (), 3, 0), user("u5", ("Offboarded",), 0, 25)]

NO_EVIDENCE = [{}, [], {"errors": [{"message": "unauthorized"}]}, {"data": None}, {"statusCode": 403, "message": "forbidden"}, "not json", [{"foo": 1}], {"data": [], "validation": {"status": "valid", "errors": [], "warnings": []}}]
KEYS = {"confirmedlicensepurchased": "confirmedLicensePurchased", "unsanctionedsaasappcount": "unsanctionedSaasAppCount",
        "offboardeduserswithsaasaccesscount": "offboardedUsersWithSaasAccessCount", "saasmfacoveragepercentage": "saasMfaCoveragePercentage",
        "saasssocoveragepercentage": "saasSsoCoveragePercentage"}
FIXTURE = {"confirmedlicensepurchased": APPS, "unsanctionedsaasappcount": APPS, "saasmfacoveragepercentage": APPS,
           "offboardeduserswithsaasaccesscount": USERS, "saasssocoveragepercentage": USERS}
ALL = list(KEYS)
APP_KEYS = [n for n in ALL if FIXTURE[n] is APPS]
USER_KEYS = [n for n in ALL if FIXTURE[n] is USERS]


@pytest.mark.parametrize("name", ALL)
@pytest.mark.parametrize("body", NO_EVIDENCE)
def test_no_evidence_is_not_measured(name, body):
    assert not_measured(run(name, body), name)


@pytest.mark.parametrize("name", ALL)
@pytest.mark.parametrize("flag", ["paginationTruncated", "truncated"])
@pytest.mark.parametrize("beside_stats", [True, False])
def test_partial_read_is_not_measured(name, flag, beside_stats):
    env = paged(OUT_KEY[name], FIXTURE[name])
    body = dict(env, **{flag: True}) if beside_stats else {flag: True, "apiResponse": env}
    assert not_measured(run(name, body), name)


@pytest.mark.parametrize("name", ALL)
def test_pagination_stats_truncated_is_not_measured(name):
    assert not_measured(run(name, paged(OUT_KEY[name], FIXTURE[name], truncated=True)), name)


@pytest.mark.parametrize("name", ALL)
def test_unreported_completeness_is_not_measured(name):
    key = OUT_KEY[name]
    assert not_measured(run_raw(name, FIXTURE[name]), name)
    assert not_measured(run_raw(name, {key: FIXTURE[name]}), name)
    assert not_measured(run_raw(name, {key: FIXTURE[name], "paginationStats": {}}), name)
    assert not_measured(run_raw(name, {key: FIXTURE[name], "paginationStats": {key: {"paginationTruncated": "false"}}}), name)
    assert not_measured(run_raw(name, {key: FIXTURE[name], "paginationStats": {"other": {"paginationTruncated": False}}}), name)
    assert not_measured(run_raw(name, {"apiResponse": FIXTURE[name]}), name)


@pytest.mark.parametrize("name", ALL)
def test_reported_complete_list_is_scored(name):
    assert value(run(name, paged(OUT_KEY[name], FIXTURE[name])), name) is not None
    assert value(run(name, {"apiResponse": paged(OUT_KEY[name], FIXTURE[name])}), name) is not None


@pytest.mark.parametrize("name", ALL)
def test_validation_envelope_is_unwrapped(name):
    out = run(name, {"data": paged(OUT_KEY[name], FIXTURE[name]), "validation": {"status": "valid", "errors": [], "warnings": []}})
    assert value(out, name) is not None
    assert out["additionalInfo"]["validation"]["status"] == "valid"


@pytest.mark.parametrize("name", ["unsanctionedsaasappcount", "saasmfacoveragepercentage", "offboardeduserswithsaasaccesscount", "saasssocoveragepercentage"])
@pytest.mark.parametrize("grip_data", [None, {}, "text", 7])
def test_records_without_readable_grip_data_are_not_measured(name, grip_data):
    body = [dict(r, gripData=grip_data) for r in FIXTURE[name]]
    assert not_measured(run(name, body), name)


@pytest.mark.parametrize("name,field", [("unsanctionedsaasappcount", "numberOfUsers"), ("saasmfacoveragepercentage", "numberOfUsers"),
                                        ("offboardeduserswithsaasaccesscount", "numberOfSaas"), ("saasssocoveragepercentage", "numberOfSaas")])
@pytest.mark.parametrize("bad", ["x", True, None, 2.5, [3]])
def test_one_unreadable_count_voids_the_run(name, field, bad):
    body = copy.deepcopy(FIXTURE[name])
    body[0]["gripData"][field] = bad
    assert not_measured(run(name, body), name)


@pytest.mark.parametrize("name,field", [("unsanctionedsaasappcount", "numberOfUsers"), ("saasmfacoveragepercentage", "numberOfUsers"),
                                        ("offboardeduserswithsaasaccesscount", "numberOfSaas"), ("saasssocoveragepercentage", "numberOfSaas")])
def test_digit_string_count_still_reads(name, field):
    body = copy.deepcopy(FIXTURE[name])
    for r in body:
        r["gripData"][field] = str(r["gripData"][field])
    assert value(run(name, body), name) == value(run(name, FIXTURE[name]), name)


@pytest.mark.parametrize("wrap", [lambda x: x, lambda x: {"apiResponse": x}, lambda x: {"data": x}, lambda x: {"result": {"apiResponse": x}}])
def test_license_true_on_populated_list(wrap):
    out = run("confirmedlicensepurchased", wrap(paged("apps", APPS)))
    assert value(out, "confirmedlicensepurchased") is True
    assert out["transformedResponse"]["saasApplicationCount"] == 4


def test_unsanctioned_counts_only_tagged_apps_with_users():
    out = run("unsanctionedsaasappcount", APPS)
    assert value(out, "unsanctionedsaasappcount") == 1
    assert out["transformedResponse"]["unsanctionedAppNames"] == ["b"]
    assert "Examples: b." in out["additionalInfo"]["evaluation"]["failReasons"][0]
    clean = run("unsanctionedsaasappcount", [app("a"), app("c", "new")])
    assert value(clean, "unsanctionedsaasappcount") == 0
    assert clean["additionalInfo"]["evaluation"]["passReasons"]


def test_unsanctioned_missing_tag_is_not_measured_and_negative_users_not_in_use():
    body = [app("a"), app("b", "unsanctioned", -1)]
    assert value(run("unsanctionedsaasappcount", body), "unsanctionedsaasappcount") == 0
    for tag in (None, "", 3):
        broken = [app("a"), dict(app("b"), gripData={"sanctionTag": tag, "numberOfUsers": 1})]
        assert not_measured(run("unsanctionedsaasappcount", broken), "unsanctionedsaasappcount")


def test_unsanctioned_examples_are_names_only_and_bounded():
    body = [app("app" + str(i), "unsanctioned", 1) for i in range(12)] + [dict(app("x", "unsanctioned", 1), name=None)]
    out = run("unsanctionedsaasappcount", body)
    assert value(out, "unsanctionedsaasappcount") == 13
    assert len(out["transformedResponse"]["unsanctionedAppNames"]) == 10
    reason = out["additionalInfo"]["evaluation"]["failReasons"][0]
    assert "and 3 more" in reason and "None" not in reason and ".example" not in reason


def test_offboarded_requires_every_platform_offboarded_and_saas_access():
    out = run("offboardeduserswithsaasaccesscount", USERS)
    # u2 (offboarded, 5 apps) counts; u3 still onboarded somewhere; u4 has no platform record; u5 has no SaaS
    assert value(out, "offboardeduserswithsaasaccesscount") == 1
    assert out["transformedResponse"]["identitiesJudged"] == 4
    assert out["transformedResponse"]["identitiesTotal"] == 5


def test_offboarded_no_platform_record_anywhere_is_not_measured():
    assert not_measured(run("offboardeduserswithsaasaccesscount", [user("u4", (), 3), user("u6", (), 1)]), "offboardeduserswithsaasaccesscount")
    no_activity = [{"id": "u7", "gripData": {"numberOfSaas": 3}}]
    assert not_measured(run("offboardeduserswithsaasaccesscount", no_activity), "offboardeduserswithsaasaccesscount")


@pytest.mark.parametrize("row", [{"platform": "okta"}, {"platform": "okta", "status": None}, {"platform": "okta", "status": ""}, {"platform": "okta", "status": 4}])
def test_offboarded_platform_row_without_status_is_not_measured(row):
    body = [user("u1"), user("u2", ("Offboarded",), 5)]
    body[1]["gripData"]["activity"]["platformsActivity"].append(row)
    assert not_measured(run("offboardeduserswithsaasaccesscount", body), "offboardeduserswithsaasaccesscount")


def test_offboarded_count_is_exact_when_every_record_reads():
    body = [user("u1"), user("u2", ("Offboarded",), 5), user("u3", ("offboarded", "OFFBOARDED"), 1), user("u8", ("Offboarded",), 0)]
    out = run("offboardeduserswithsaasaccesscount", body)
    assert value(out, "offboardeduserswithsaasaccesscount") == 2
    assert out["additionalInfo"]["evaluation"]["failReasons"]


def test_mfa_coverage_ignores_unknown_and_unused_apps():
    out = run("saasmfacoveragepercentage", APPS)
    # in use with known status: a (Enabled), b (Not Enabled); c Unknown; d has no users
    assert value(out, "saasmfacoveragepercentage") == 50.0
    assert out["transformedResponse"]["appsWithKnownMfaStatus"] == 2
    assert not_measured(run("saasmfacoveragepercentage", [app("a", mfa="Unknown")]), "saasmfacoveragepercentage")
    assert not_measured(run("saasmfacoveragepercentage", [app("a", mfa=None), app("b", mfa=3)]), "saasmfacoveragepercentage")


def test_mfa_partial_counts_as_known_but_not_enabled():
    out = run("saasmfacoveragepercentage", [app("a", mfa="Partial"), app("b", mfa="Enabled"), app("c", mfa="enabled ")])
    assert value(out, "saasmfacoveragepercentage") == 66.7


def test_sso_coverage_averages_identities_with_saas_usage():
    out = run("saasssocoveragepercentage", USERS)
    # u1 75, u2 50, u3 100, u4 0 (u5 has no SaaS) -> 56.25 -> 56.2
    assert value(out, "saasssocoveragepercentage") == 56.2
    assert out["transformedResponse"]["identitiesMeasured"] == 4
    assert out["transformedResponse"]["identitiesFullyOnSso"] == 1
    assert out["transformedResponse"]["identitiesWithoutReadableSso"] == 0


@pytest.mark.parametrize("bad", [250, -10, float("nan"), "75", True, None])
def test_sso_out_of_range_values_are_left_out(bad):
    out = run("saasssocoveragepercentage", [user("u1", sso=50), user("u2", sso=bad)])
    assert value(out, "saasssocoveragepercentage") == 50.0
    assert out["transformedResponse"]["identitiesWithoutReadableSso"] == 1
    assert "left out" in out["additionalInfo"]["evaluation"]["passReasons"][0]
    assert not_measured(run("saasssocoveragepercentage", [user("u2", sso=bad)]), "saasssocoveragepercentage")


def test_sso_no_identity_with_saas_usage_is_not_measured():
    assert not_measured(run("saasssocoveragepercentage", [user("u5", saas=0), user("u6", saas=-2)]), "saasssocoveragepercentage")
