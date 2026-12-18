"""Unit tests for the Axonius Software Assets transforms.

Fixtures are synthetic: made-up adapter names and counts shaped like the Axonius REST API v2 answers
(POST /api/v2/assets/<type>/count -> {"value": N}; GET /api/v2/adapters; GET /api/settings/meta/about).
No real tenant data is used.
"""
import importlib.util
import json
import pathlib
from datetime import datetime, timedelta, timezone

import pytest

HERE = pathlib.Path(__file__).parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform


KEYS = [
    "confirmedLicensePurchased", "isEPPConfigured", "isEPPDeployed", "missingAgentDevicesCount",
    "headlessAgentDevicesCount", "isManagedBySSO", "shadowSaaSAppsCount", "softwareEndOfLifeCount",
    "softwareEndOfSupportCount", "unapprovedSoftwareCount", "riskAcceptedSoftwareCount",
    "excessiveWritePermissionExtensionsCount", "isLicenseActive", "inactiveLicenseCount",
]
T = {k: load(k.lower()) for k in KEYS}


def value(key, body):
    return T[key](body)["transformedResponse"][key]


def status(key, body):
    return T[key](body)["additionalInfo"]["dataCollection"]["status"]


def c(n):
    return {"value": n}


def adapter(name, ok=0, err=0):
    return {"id": name, "plugin_name": name, "status": "down",
            "connections_count": {"success_count": ok, "error_count": err, "inactive_count": 0, "total_count": ok + err}}


ADAPTERS = {"adapters": [adapter("active_directory_adapter", 1), adapter("crowd_strike_adapter", 1),
                         adapter("sentinelone_adapter"), adapter("sophos_central_adapter", 0, 1)]}
NO_EPP = {"adapters": [adapter("active_directory_adapter", 1), adapter("crowd_strike_adapter", 0, 1)]}


def about(expiry):
    return {"data": {"attributes": {"Build Date": "2026-11-22", "Contract Expiry Date": expiry,
                                    "Installed Version": "1_0_0_0"}, "type": "about_schema"}}


def days_from_now(n):
    return (datetime.now(timezone.utc) + timedelta(days=n)).date().isoformat()


# ---- bad bodies: nothing may be asserted from them ----------------------------------------------------------
BAD = [
    {}, [], None, "", "not json", {"errors": [{"error": "Forbidden", "description": "no permission"}]},
    {"error": True, "message": "Unauthorized"}, {"message": "Too Many Requests", "retry_after": 30},
    {"data": []}, {"value": 3}, 42, [{"value": 1}], {"adapters": []},
    "<html><head><title>405 Not Allowed</title></head></html>",
]


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("body", BAD)
def test_bad_bodies_are_not_evaluated(key, body):
    result = T[key](body)
    assert result["transformedResponse"][key] is None
    assert result["additionalInfo"]["dataCollection"]["status"] == "error"


@pytest.mark.parametrize("key", KEYS)
def test_poisoned_body_is_not_evaluated(key):
    class Poison(dict):
        def get(self, *args, **kwargs):
            raise RuntimeError("boom")
        __getitem__ = get
        __contains__ = lambda self, k: (_ for _ in ()).throw(RuntimeError("boom"))
    assert value(key, Poison(a=1)) is None


@pytest.mark.parametrize("key", KEYS)
def test_json_string_input_is_read(key):
    assert value(key, json.dumps({"errors": ["x"]})) is None


# ---- confirmedLicensePurchased -------------------------------------------------------------------------------
def test_contract_in_future_is_true():
    assert value("confirmedLicensePurchased", about(days_from_now(30))) is True


def test_contract_expiring_today_is_true():
    assert value("confirmedLicensePurchased", about(days_from_now(0))) is True


def test_contract_in_past_is_false():
    assert value("confirmedLicensePurchased", about(days_from_now(-1))) is False


def test_contract_reads_through_the_unwrapped_data_object():
    body = {"attributes": {"Contract Expiry Date": days_from_now(5)}, "type": "about_schema"}
    assert value("confirmedLicensePurchased", body) is True


@pytest.mark.parametrize("attrs", [{"Installed Version": "1_0"}, {"Contract Expiry Date": ""},
                                   {"Contract Expiry Date": "soon"}, {"Contract Expiry Date": None}, {}])
def test_version_alone_or_unreadable_date_is_not_a_licence(attrs):
    body = {"data": {"attributes": attrs}}
    assert value("confirmedLicensePurchased", body) is None
    assert status("confirmedLicensePurchased", body) == "error"


# ---- isEPPConfigured -----------------------------------------------------------------------------------------
def test_epp_adapter_connected_is_true():
    result = T["isEPPConfigured"](ADAPTERS)
    assert result["transformedResponse"]["isEPPConfigured"] is True
    assert result["transformedResponse"]["connectedEppAdapters"] == ["crowd_strike_adapter"]


def test_epp_adapter_with_only_failed_connections_is_false():
    assert value("isEPPConfigured", NO_EPP) is False


def test_non_epp_adapters_only_is_false():
    assert value("isEPPConfigured", {"adapters": [adapter("active_directory_adapter", 2)]}) is False


def test_adapter_list_as_bare_list_is_read():
    assert value("isEPPConfigured", ADAPTERS["adapters"]) is True


def test_adapter_without_connection_counts_is_not_connected():
    assert value("isEPPConfigured", {"adapters": [{"plugin_name": "crowd_strike_adapter"}]}) is False


def test_success_count_as_bool_is_not_a_connection():
    item = {"plugin_name": "crowd_strike_adapter", "connections_count": {"success_count": True}}
    assert value("isEPPConfigured", {"adapters": [item]}) is False


# ---- device coverage -----------------------------------------------------------------------------------------
def devices(adapters=ADAPTERS, scope=100, without=2):
    return {"adapterList": adapters, "inScopeDevices": c(scope), "devicesWithoutEpp": c(without)}


def test_deployed_true_at_or_above_the_bar():
    r = T["isEPPDeployed"](devices(scope=100, without=5))["transformedResponse"]
    assert r["isEPPDeployed"] is True and r["coveragePercent"] == 95.0 and r["minimumPercent"] == 95


def test_deployed_false_below_the_bar():
    assert value("isEPPDeployed", devices(scope=100, without=6)) is False


def test_deployed_not_evaluated_when_no_epp_adapter_is_connected():
    assert value("isEPPDeployed", devices(adapters=NO_EPP, scope=100, without=0)) is None
    assert status("isEPPDeployed", devices(adapters=NO_EPP, scope=100, without=0)) == "error"


@pytest.mark.parametrize("body", [
    devices(scope=0, without=0), devices(scope=3, without=4),
    {"adapterList": ADAPTERS, "inScopeDevices": c(10)},
    {"adapterList": ADAPTERS, "devicesWithoutEpp": c(1)},
    {"inScopeDevices": c(10), "devicesWithoutEpp": c(1)},
    {"adapterList": ADAPTERS, "inScopeDevices": {"errors": ["x"]}, "devicesWithoutEpp": c(1)},
    {"adapterList": ADAPTERS, "inScopeDevices": c(-1), "devicesWithoutEpp": c(1)},
    {"adapterList": ADAPTERS, "inScopeDevices": {"value": True}, "devicesWithoutEpp": c(0)},
    {"adapterList": ADAPTERS, "inScopeDevices": {"value": "10"}, "devicesWithoutEpp": c(0)},
])
def test_coverage_checks_do_not_evaluate_on_missing_or_contradictory_reads(body):
    assert value("isEPPDeployed", body) is None
    assert value("missingAgentDevicesCount", body) is None


def test_missing_agent_count_is_the_second_count():
    assert value("missingAgentDevicesCount", devices(scope=50, without=7)) == 7


def test_missing_agent_zero_needs_computers_and_a_connected_tool():
    assert value("missingAgentDevicesCount", devices(scope=50, without=0)) == 0
    assert value("missingAgentDevicesCount", devices(adapters=NO_EPP, scope=50, without=50)) is None


# ---- headlessAgentDevicesCount -------------------------------------------------------------------------------
def headless(adapters=ADAPTERS, with_software=64, **counts):
    body = {"adapterList": adapters, "devicesWithSoftwareIds": c(with_software)}
    for name, n in counts.items():
        body[name] = c(n)
    return body


def test_headless_sums_connected_adapters_only():
    adapters = {"adapters": [adapter("crowd_strike_adapter", 1), adapter("cisco_amp_adapter", 1),
                             adapter("defender_atp_adapter", 0)]}
    body = headless(adapters, headlessCrowdStrike=2, headlessCiscoAmp=3, headlessDefenderAtp=19)
    r = T["headlessAgentDevicesCount"](body)["transformedResponse"]
    assert r["headlessAgentDevicesCount"] == 5
    assert r["headlessByAdapter"] == {"crowd_strike_adapter": 2, "cisco_amp_adapter": 3}


def test_headless_zero_when_connected_tool_has_none():
    assert value("headlessAgentDevicesCount", headless(headlessCrowdStrike=0)) == 0


def test_headless_zero_needs_the_installed_software_control():
    # An unknown AQL field counts 0 silently: with no computer listing installed software, 0 proves nothing.
    assert value("headlessAgentDevicesCount", headless(with_software=0, headlessCrowdStrike=0)) is None
    assert status("headlessAgentDevicesCount", headless(with_software=0, headlessCrowdStrike=0)) == "error"
    body = headless(headlessCrowdStrike=0)
    del body["devicesWithSoftwareIds"]
    assert value("headlessAgentDevicesCount", body) is None
    body["devicesWithSoftwareIds"] = {"errors": ["x"]}
    assert value("headlessAgentDevicesCount", body) is None


def test_headless_not_evaluated_when_a_connected_tool_count_is_missing():
    adapters = {"adapters": [adapter("crowd_strike_adapter", 1), adapter("cisco_amp_adapter", 1)]}
    assert value("headlessAgentDevicesCount", headless(adapters, headlessCrowdStrike=0)) is None


def test_headless_not_evaluated_without_a_connected_tool():
    assert value("headlessAgentDevicesCount", headless(NO_EPP, headlessCrowdStrike=0)) is None


# ---- isManagedBySSO ------------------------------------------------------------------------------------------
def test_sso_true_when_all_managed_apps_use_sso():
    assert value("isManagedBySSO", {"managedApps": c(8), "managedBySsoApps": c(8)}) is True


def test_sso_false_below_the_bar():
    r = T["isManagedBySSO"]({"managedApps": c(8), "managedBySsoApps": c(5)})["transformedResponse"]
    assert r["isManagedBySSO"] is False and r["ssoPercent"] == 62.5


def test_sso_false_at_zero_of_some():
    assert value("isManagedBySSO", {"managedApps": c(8), "managedBySsoApps": c(0)}) is False


@pytest.mark.parametrize("body", [{"managedApps": c(0), "managedBySsoApps": c(0)},
                                  {"managedApps": c(3), "managedBySsoApps": c(4)},
                                  {"managedApps": c(3)}, {"managedBySsoApps": c(3)}])
def test_sso_not_evaluated_without_managed_apps_or_with_contradiction(body):
    assert value("isManagedBySSO", body) is None


# ---- plain count checks: (key, control key, subject key) -----------------------------------------------------
COUNTS = [
    ("shadowSaaSAppsCount", "discoveredApps", "shadowApps"),
]


@pytest.mark.parametrize("key,control,subject", COUNTS)
def test_count_returns_the_subject_count(key, control, subject):
    assert value(key, {control: c(100), subject: c(7)}) == 7


@pytest.mark.parametrize("key,control,subject", COUNTS)
def test_count_zero_needs_a_non_empty_population(key, control, subject):
    assert value(key, {control: c(100), subject: c(0)}) == 0
    assert value(key, {control: c(0), subject: c(0)}) is None
    assert status(key, {control: c(0), subject: c(0)}) == "error"


@pytest.mark.parametrize("key,control,subject", COUNTS)
def test_count_not_evaluated_on_missing_or_contradictory_reads(key, control, subject):
    assert value(key, {control: c(100)}) is None
    assert value(key, {subject: c(1)}) is None
    assert value(key, {control: c(5), subject: c(6)}) is None
    assert value(key, {control: {"errors": ["x"]}, subject: c(0)}) is None


@pytest.mark.parametrize("key,control,subject", COUNTS)
def test_count_reads_through_wrapped_step_bodies(key, control, subject):
    assert value(key, {control: {"apiResponse": c(10)}, subject: {"data": c(2)}}) == 2


# ---- software registry checks --------------------------------------------------------------------------------
# (key, population control, gate control, subject). The gate proves the field the subject filters on exists: an
# unknown AQL field counts 0 silently, so a 0 subject with a 0 gate is "not measured", never a pass.
REGISTRY = [
    ("unapprovedSoftwareCount", "softwareTotal", "softwareWithStatus", "notApprovedSoftware"),
    ("riskAcceptedSoftwareCount", "softwareTotal", "softwareWithStatus", "riskAcceptedSoftware"),
    ("softwareEndOfLifeCount", "softwareTotal", "softwareWithEolStatus", "endOfLifeSoftware"),
    ("softwareEndOfSupportCount", "softwareTotal", "softwareWithEolStatus", "endOfSupportSoftware"),
    ("excessiveWritePermissionExtensionsCount", "extensionTotal", "extensionsWithPermissions", "writeExtensions"),
]


@pytest.mark.parametrize("key,total,gate,subject", REGISTRY)
def test_gated_count_when_the_field_is_in_use(key, total, gate, subject):
    body = {total: c(100), gate: c(60), subject: c(4)}
    assert value(key, body) == 4
    body[subject] = c(0)
    assert value(key, body) == 0


@pytest.mark.parametrize("key,total,gate,subject", REGISTRY)
def test_gated_count_not_evaluated_when_the_field_is_absent(key, total, gate, subject):
    body = {total: c(100), gate: c(0), subject: c(0)}
    assert value(key, body) is None
    assert status(key, body) == "error"


@pytest.mark.parametrize("key,total,gate,subject", REGISTRY)
def test_gated_count_not_evaluated_on_contradiction_or_missing(key, total, gate, subject):
    if key != "softwareEndOfSupportCount":  # EOS is bounded by the total, not by the EOL-flagged control
        assert value(key, {total: c(100), gate: c(3), subject: c(4)}) is None
    assert value(key, {total: c(100), subject: c(0)}) is None
    assert value(key, {total: c(100), gate: c(5)}) is None
    assert value(key, {total: c(0), gate: c(0), subject: c(0)}) is None
    assert value(key, {total: c(100), gate: {"errors": ["x"]}, subject: c(0)}) is None


@pytest.mark.parametrize("key,total,gate,subject", REGISTRY)
def test_gated_count_not_evaluated_when_the_flag_count_exceeds_the_population(key, total, gate, subject):
    assert value(key, {total: c(10), gate: c(11), subject: c(0)}) is None
    assert status(key, {total: c(10), gate: c(11), subject: c(0)}) == "error"


def test_clean_tenant_can_read_zero_end_of_support():
    # Enrichment ran (600 titles carry the end-of-life flag) and no title is past end of support: a real 0.
    body = {"softwareTotal": c(1000), "softwareWithEolStatus": c(600), "endOfSupportSoftware": c(0)}
    assert value("softwareEndOfSupportCount", body) == 0
    assert value("softwareEndOfSupportCount", {**body, "softwareWithEolStatus": c(0)}) is None


def test_end_of_support_may_exceed_the_end_of_life_flagged_count_within_the_total():
    # EOS is its own population: compared with the software total, not with the EOL-flagged control.
    body = {"softwareTotal": c(1000), "softwareWithEolStatus": c(600), "endOfSupportSoftware": c(700)}
    assert value("softwareEndOfSupportCount", body) == 700
    assert value("softwareEndOfSupportCount", {**body, "endOfSupportSoftware": c(1001)}) is None


@pytest.mark.parametrize("key,total,gate,subject", REGISTRY)
def test_gated_count_reads_through_wrapped_step_bodies(key, total, gate, subject):
    assert value(key, {total: {"apiResponse": c(10)}, gate: {"response": c(5)}, subject: {"data": c(2)}}) == 2


# ---- inactiveLicenseCount ------------------------------------------------------------------------------------
def licences(total=20, active=18, inactive=2):
    return {"licenseTotal": c(total), "activeLicenses": c(active), "inactiveLicenses": c(inactive)}


def test_inactive_license_count_is_the_inactive_count():
    assert value("inactiveLicenseCount", licences()) == 2
    assert value("inactiveLicenseCount", licences(inactive=0, active=20)) == 0


@pytest.mark.parametrize("body", [
    licences(total=0, active=0, inactive=0),
    licences(total=20, active=0, inactive=0),   # field unknown: both status counts 0
    licences(total=5, active=4, inactive=3),    # contradiction
    {"licenseTotal": c(20), "inactiveLicenses": c(0)},
    {"licenseTotal": c(20), "activeLicenses": c(15)},
    {"activeLicenses": c(40), "inactiveLicenses": c(0)},
    {"licenseTotal": c(20), "activeLicenses": {"errors": ["x"]}, "inactiveLicenses": c(0)},
])
def test_inactive_license_count_not_evaluated_without_a_known_status(body):
    assert value("inactiveLicenseCount", body) is None


# ---- isLicenseActive -----------------------------------------------------------------------------------------
def test_license_active_true_only_when_every_known_record_is_active():
    r = T["isLicenseActive"]({"licenseTotal": c(10), "activeLicenses": c(10), "inactiveLicenses": c(0)})["transformedResponse"]
    assert r["isLicenseActive"] is True and r["activePercent"] == 100.0 and r["minimumPercent"] == 100
    # records with no status are not counted either way
    assert value("isLicenseActive", {"licenseTotal": c(10), "activeLicenses": c(6), "inactiveLicenses": c(0)}) is True


def test_license_active_false_with_any_inactive_record():
    # the bar is 100: one inactive record in a hundred, and nine in ten, both fail
    assert value("isLicenseActive", {"licenseTotal": c(100), "activeLicenses": c(99), "inactiveLicenses": c(1)}) is False
    assert value("isLicenseActive", {"licenseTotal": c(10), "activeLicenses": c(9), "inactiveLicenses": c(1)}) is False
    assert value("isLicenseActive", {"licenseTotal": c(10), "activeLicenses": c(8), "inactiveLicenses": c(2)}) is False
    assert value("isLicenseActive", {"licenseTotal": c(3), "activeLicenses": c(0), "inactiveLicenses": c(3)}) is False


@pytest.mark.parametrize("body", [{"licenseTotal": c(0), "activeLicenses": c(0), "inactiveLicenses": c(0)},
                                  {"activeLicenses": c(3)}, {"inactiveLicenses": c(3)}])
def test_license_active_not_evaluated_without_known_status(body):
    assert value("isLicenseActive", body) is None


# ---- headline: the same input never passes a gate it has not earned ------------------------------------------
def test_error_envelopes_in_every_step_do_not_pass_count_checks():
    err = {"errors": [{"error": "Forbidden"}]}
    for key, control, subject in COUNTS:
        assert value(key, {control: err, subject: err}) is None
    for key, total, gate, subject in REGISTRY:
        assert value(key, {total: err, gate: err, subject: err}) is None
    assert value("inactiveLicenseCount", {"licenseTotal": err, "activeLicenses": err, "inactiveLicenses": err}) is None


def test_results_carry_no_input_values_beyond_counts():
    r = T["isEPPConfigured"](ADAPTERS)
    text = json.dumps(r)
    assert "api-key" not in text and "secret" not in text.lower()


# ---- Revision 2: guidance lists, named reasons, recommendations ----------------------------------------------
def rows(field, *values):
    return {"assets": [{"internal_axon_id": "id-%d" % i, field: v} for i, v in enumerate(values)],
            "meta": {"page": {"number": 1, "size": len(values), "totalPages": 1, "totalResources": len(values)}}}


def reasons(key, body):
    ev = T[key](body)["additionalInfo"]["evaluation"]
    return ev["passReasons"], ev["failReasons"], ev["additionalFindings"], ev["recommendations"]


def fail_text(key, body):
    return " | ".join(reasons(key, body)[1])


# (key, base body, list key, list body, expected names in the fail reason)
NAMED = [
    ("softwareEndOfLifeCount", {"softwareTotal": c(100), "softwareWithEolStatus": c(60), "endOfLifeSoftware": c(12)},
     "endOfLifeList", rows("specific_data.data.software_name_preferred", "Alpha Suite", "Beta Viewer"), ["Alpha Suite", "Beta Viewer"]),
    ("softwareEndOfSupportCount", {"softwareTotal": c(100), "softwareWithEolStatus": c(60), "endOfSupportSoftware": c(3)},
     "endOfSupportList", rows("specific_data.data.software_name_preferred", "Gamma Server"), ["Gamma Server"]),
    ("shadowSaaSAppsCount", {"discoveredApps": c(50), "shadowApps": c(30)},
     "shadowAppsList", rows("specific_data.data.name", ["ExampleChat"], ["ExampleDocs"]), ["ExampleChat", "ExampleDocs"]),
    ("isManagedBySSO", {"managedApps": c(8), "managedBySsoApps": c(2)},
     "appsNotBySsoList", rows("specific_data.data.name", ["ExampleCRM"]), ["ExampleCRM"]),
    ("isEPPDeployed", devices(scope=100, without=20),
     "devicesWithoutEppList", rows("specific_data.data.hostname", ["host-001"], ["host-002"]), ["host-001", "host-002"]),
    ("missingAgentDevicesCount", devices(scope=100, without=20),
     "devicesWithoutEppList", rows("specific_data.data.hostname", ["host-001"], ["host-002"]), ["host-001", "host-002"]),
    ("isLicenseActive", {"licenseTotal": c(10), "activeLicenses": c(5), "inactiveLicenses": c(5)},
     "inactiveLicensesList", rows("specific_data.data.license_name", "Example Licence A"), ["Example Licence A"]),
    ("inactiveLicenseCount", licences(total=10, active=6, inactive=4),
     "inactiveLicensesList", rows("specific_data.data.license_name", "Example Licence A"), ["Example Licence A"]),
]


@pytest.mark.parametrize("key,base,list_key,listing,names", NAMED)
def test_fail_reason_names_the_top_items_and_how_many_more(key, base, list_key, listing, names):
    text = fail_text(key, dict(base, **{list_key: listing}))
    for name in names:
        assert name in text, (key, text)
    assert any(name in f for f in reasons(key, dict(base, **{list_key: listing}))[2] for name in names)


@pytest.mark.parametrize("key,base,list_key,listing,names", NAMED)
def test_guidance_never_changes_the_value(key, base, list_key, listing, names):
    plain = T[key](base)["transformedResponse"]
    for guidance in (listing, None, {}, [], "junk", {"assets": "junk"}, {"assets": [None, 3, "x"]}, {"apiResponse": {"stepError": True, "statusCode": 500}},
                     {"assets": [{"specific_data.data.name": 5}]}):
        body = dict(base)
        if guidance is not None:
            body[list_key] = guidance
        got = T[key](body)
        assert got["transformedResponse"] == plain or key in ("headlessAgentDevicesCount",), (key, guidance)
        assert got["additionalInfo"]["dataCollection"]["status"] == "success"


def fails_have_numbers(key, base):
    return any(ch.isdigit() for ch in fail_text(key, base))


@pytest.mark.parametrize("key,base,list_key,listing,names", NAMED)
def test_a_missing_list_leaves_the_count_wording_and_a_note(key, base, list_key, listing, names):
    text = fail_text(key, base)
    assert text and not any(n in text for n in names)
    assert fails_have_numbers(key, base)


def test_a_count_check_with_a_list_notes_when_the_list_is_missing():
    findings = reasons("softwareEndOfLifeCount", {"softwareTotal": c(100), "softwareWithEolStatus": c(60), "endOfLifeSoftware": c(12)})[2]
    assert any("count stands without names" in f for f in findings)


def test_list_larger_than_the_count_is_capped_by_and_n_more():
    names = ["App %d" % i for i in range(10)]
    body = {"discoveredApps": c(50), "shadowApps": c(30), "shadowAppsList": rows("specific_data.data.name", *names)}
    text = fail_text("shadowSaaSAppsCount", body)
    assert "App 0" in text and "App 9" in text and "and 20 more" in text


def test_duplicate_and_blank_names_are_dropped():
    body = {"discoveredApps": c(50), "shadowApps": c(3),
            "shadowAppsList": rows("specific_data.data.name", ["Dup"], ["Dup"], [""], None)}
    text = fail_text("shadowSaaSAppsCount", body)
    assert text.count("Dup") == 1


def test_pass_reasons_say_how_many_were_checked():
    p = reasons("shadowSaaSAppsCount", {"discoveredApps": c(50), "shadowApps": c(0)})[0][0]
    assert "50" in p
    p = reasons("softwareEndOfLifeCount", {"softwareTotal": c(100), "softwareWithEolStatus": c(60), "endOfLifeSoftware": c(0)})[0][0]
    assert "100" in p
    p = reasons("isEPPDeployed", devices(scope=100, without=3))[0][0]
    assert "97 of 100" in p and "95%" in p
    p = reasons("isManagedBySSO", {"managedApps": c(4), "managedBySsoApps": c(4)})[0][0]
    assert "4 of 4" in p and "100%" in p


def test_epp_deployed_fail_says_the_gap_to_the_bar():
    text = fail_text("isEPPDeployed", devices(scope=200, without=40))
    assert "160 of 200" in text and "80.0%" in text and "95%" in text and "30 more" in text and "40 have none" in text


def test_sso_fail_says_how_many_are_not_behind_sso():
    text = fail_text("isManagedBySSO", {"managedApps": c(8), "managedBySsoApps": c(0)})
    assert "0 of 8" in text and "8 are not behind SSO" in text and "100%" in text


def test_license_fail_says_how_many_records_are_not_active():
    text = fail_text("isLicenseActive", {"licenseTotal": c(10), "activeLicenses": c(8), "inactiveLicenses": c(2)})
    assert "2 of 10 licence records with a known status are not active" in text and "below the" not in text
    ok = reasons("isLicenseActive", {"licenseTotal": c(10), "activeLicenses": c(10), "inactiveLicenses": c(0)})[0][0]
    assert "All 10 licence records with a known status are active" in ok


@pytest.mark.parametrize("key,body", [
    ("isEPPDeployed", devices(scope=200, without=40)),
    ("missingAgentDevicesCount", devices(scope=200, without=40)),
    ("isManagedBySSO", {"managedApps": c(8), "managedBySsoApps": c(0)}),
    ("shadowSaaSAppsCount", {"discoveredApps": c(50), "shadowApps": c(30)}),
    ("softwareEndOfLifeCount", {"softwareTotal": c(100), "softwareWithEolStatus": c(60), "endOfLifeSoftware": c(12)}),
    ("softwareEndOfSupportCount", {"softwareTotal": c(100), "softwareWithEolStatus": c(60), "endOfSupportSoftware": c(3)}),
    ("unapprovedSoftwareCount", {"softwareTotal": c(100), "softwareWithStatus": c(60), "notApprovedSoftware": c(3)}),
    ("riskAcceptedSoftwareCount", {"softwareTotal": c(100), "softwareWithStatus": c(60), "riskAcceptedSoftware": c(3)}),
    ("excessiveWritePermissionExtensionsCount", {"extensionTotal": c(10), "extensionsWithPermissions": c(9), "writeExtensions": c(4)}),
    ("isLicenseActive", {"licenseTotal": c(10), "activeLicenses": c(8), "inactiveLicenses": c(2)}),
    ("inactiveLicenseCount", licences(total=10, active=6, inactive=4)),
    ("isEPPConfigured", NO_EPP),
    ("confirmedLicensePurchased", about(days_from_now(-3))),
    ("headlessAgentDevicesCount", headless(headlessCrowdStrike=4)),
])
def test_every_fail_carries_a_concrete_axonius_recommendation_and_findings(key, body):
    passes, fails, findings, recs = reasons(key, body)
    assert fails and not passes
    assert recs and all("Axonius" in r or "licence" in r.lower() or "agent" in r.lower() for r in recs)
    assert findings
    info = T[key](body)["additionalInfo"]
    assert info["transformation"]["inputSummary"], key


def test_bars_are_named_constants_surfaced_in_the_result():
    assert T["isEPPDeployed"](devices(scope=100, without=5))["transformedResponse"]["minimumPercent"] == 95
    assert T["isLicenseActive"]({"licenseTotal": c(10), "activeLicenses": c(10), "inactiveLicenses": c(0)})["transformedResponse"]["minimumPercent"] == 100
    assert T["isManagedBySSO"]({"managedApps": c(1), "managedBySsoApps": c(1)})["transformedResponse"]["minimumPercent"] == 100
    for key, const in (("iseppdeployed", "EPP_DEPLOYED_MIN_PERCENT = 95"), ("islicenseactive", "LICENSE_ACTIVE_MIN_PERCENT = 100"),
                       ("ismanagedbysso", "SSO_MIN_PERCENT = 100")):
        assert const in (HERE / (key + ".py")).read_text()


def test_epp_configured_fail_names_connections_that_only_fail():
    text = fail_text("isEPPConfigured", NO_EPP)
    assert "CrowdStrike Falcon" in text and "failed" in text


# write permissions: the transform's wording rule must agree with the count query's regex
WRITE_RULE = r"write|\.manage(\.|$)|:manage|fullcontrol|full_access|\.send|gmail\.modify|mail\.google\.com|auth/drive$"
PERMISSIONS = ["contents:write", "Mail.ReadWrite", "User.Write.All", "Policy.Manage.All", "members:manage", "Sites.FullControl.All",
               "https://www.googleapis.com/auth/gmail.modify", "https://mail.google.com/", "https://www.googleapis.com/auth/drive", "Mail.Send",
               "DeviceManagementManagedDevices.Read.All", "Directory.Read.All", "metadata:read", "administration:read", "User.Read",
               "Group.Manage", "ManageThing", "files.sendmail", "auth/drive.readonly"]


def test_extension_guidance_names_the_write_permission_and_agrees_with_the_query_rule():
    import re
    rule = re.compile(WRITE_RULE, re.I)
    listing = rows("specific_data.data.name", *["Ext %d" % i for i in range(len(PERMISSIONS))])
    for asset, perm in zip(listing["assets"], PERMISSIONS):
        asset["specific_data.data.permissions.name"] = ["metadata:read", perm]
    body = {"extensionTotal": c(50), "extensionsWithPermissions": c(40), "writeExtensions": c(len(PERMISSIONS)), "writeExtensionsList": {"assets": listing["assets"][:10]}}
    text = fail_text("excessiveWritePermissionExtensionsCount", body)
    for i, perm in enumerate(PERMISSIONS[:10]):
        label = "Ext %d" % i
        assert label in text
        assert (("Ext %d (%s)" % (i, perm)) in text) == bool(rule.search(perm)), perm
    # the rule agrees with the regex on every permission, checked through single-extension reads
    for perm in PERMISSIONS:
        one = {"assets": [{"specific_data.data.name": "One", "specific_data.data.permissions.name": [perm]}]}
        text = fail_text("excessiveWritePermissionExtensionsCount", {"extensionTotal": c(5), "extensionsWithPermissions": c(5), "writeExtensions": c(1), "writeExtensionsList": one})
        assert (("One (%s)" % perm) in text) == bool(rule.search(perm)), perm


def test_extension_permission_as_a_plain_string_is_read():
    one = {"assets": [{"specific_data.data.name": ["One"], "specific_data.data.permissions.name": "contents:write"}]}
    assert "One (contents:write)" in fail_text("excessiveWritePermissionExtensionsCount",
        {"extensionTotal": c(5), "extensionsWithPermissions": c(5), "writeExtensions": c(1), "writeExtensionsList": one})


# ---- headless: the not-evaluated reason names which tool's read failed ----------------------------------------
def marker(status):
    return {"apiResponse": {"stepError": True, "statusCode": status, "errorSummary": "the vendor returned HTTP %d" % status}}


TWO = {"adapters": [adapter("crowd_strike_adapter", 1), adapter("cisco_amp_adapter", 1), adapter("defender_atp_adapter", 0)]}


def test_headless_names_the_tool_whose_read_failed_and_why():
    body = headless(TWO, headlessCrowdStrike=0)
    body["headlessCiscoAmp"] = marker(429)
    result = T["headlessAgentDevicesCount"](body)
    assert result["transformedResponse"]["headlessAgentDevicesCount"] is None
    assert result["additionalInfo"]["dataCollection"]["status"] == "error"
    text = " ".join(result["additionalInfo"]["evaluation"]["failReasons"])
    assert "Cisco Secure Endpoint" in text and "HTTP 429" in text and "CrowdStrike" not in text


def test_headless_names_every_failed_tool():
    body = headless(TWO)
    body["headlessCrowdStrike"] = marker(500)
    body["headlessCiscoAmp"] = marker(403)
    text = " ".join(T["headlessAgentDevicesCount"](body)["additionalInfo"]["evaluation"]["failReasons"])
    assert "CrowdStrike Falcon (HTTP 500)" in text and "Cisco Secure Endpoint (HTTP 403)" in text


def test_headless_a_missing_count_is_named_without_a_status():
    text = " ".join(T["headlessAgentDevicesCount"](headless(TWO, headlessCrowdStrike=0))["additionalInfo"]["evaluation"]["failReasons"])
    assert "Cisco Secure Endpoint (no answer)" in text


def test_headless_a_failed_read_of_an_unconnected_tool_changes_nothing():
    body = headless(TWO, headlessCrowdStrike=2, headlessCiscoAmp=1)
    body["headlessDefenderAtp"] = marker(500)
    body["headlessSentinelOne"] = marker(429)
    assert value("headlessAgentDevicesCount", body) == 3


def test_headless_a_failed_control_read_is_named():
    body = headless(TWO, headlessCrowdStrike=0, headlessCiscoAmp=0)
    body["devicesWithSoftwareIds"] = marker(500)
    text = " ".join(T["headlessAgentDevicesCount"](body)["additionalInfo"]["evaluation"]["failReasons"])
    assert "control count was not read" in text and "HTTP 500" in text


def test_headless_pass_and_fail_name_the_tools():
    ok = reasons("headlessAgentDevicesCount", headless(TWO, headlessCrowdStrike=0, headlessCiscoAmp=0))
    assert "CrowdStrike Falcon" in ok[0][0] and "64" in ok[0][0]
    bad = reasons("headlessAgentDevicesCount", headless(TWO, headlessCrowdStrike=2, headlessCiscoAmp=0))
    assert "CrowdStrike Falcon 2" in bad[1][0] and "Cisco" not in bad[1][0]


# ---- sandbox safety --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("key", KEYS)
def test_source_is_sandbox_safe(key):
    import ast
    source = (HERE / (key.lower() + ".py")).read_text()
    assert "strptime" not in source
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name in ("json", "re") for a in node.names), key
        if isinstance(node, ast.ImportFrom):
            assert node.module == "datetime", key
        if isinstance(node, ast.Name):
            assert not node.id.startswith("_"), (key, node.id)
        if isinstance(node, ast.Attribute):
            assert not node.attr.startswith("_"), (key, node.attr)
        if isinstance(node, ast.FunctionDef):
            assert not node.name.startswith("_"), (key, node.name)
        if isinstance(node, ast.arg):
            assert not node.arg.startswith("_"), (key, node.arg)


# ---- thin evidence: a flag carried by a sliver of the inventory is not evidence ------------------------------
THIN = [
    ("softwareEndOfLifeCount", "softwareTotal", "softwareWithEolStatus", "endOfLifeSoftware"),
    ("softwareEndOfSupportCount", "softwareTotal", "softwareWithEolStatus", "endOfSupportSoftware"),
    ("unapprovedSoftwareCount", "softwareTotal", "softwareWithStatus", "notApprovedSoftware"),
    ("riskAcceptedSoftwareCount", "softwareTotal", "softwareWithStatus", "riskAcceptedSoftware"),
    ("excessiveWritePermissionExtensionsCount", "extensionTotal", "extensionsWithPermissions", "writeExtensions"),
]


# The lifecycle catalog covers commercial titles only, so the end-of-life / end-of-support bar is lower.
BAR = {"softwareEndOfLifeCount": 10, "softwareEndOfSupportCount": 10}


def bar(key):
    return BAR.get(key, 50)


def test_the_evidence_bar_is_a_named_constant_in_every_gated_transform():
    for key, *_ in THIN + [("isLicenseActive",), ("inactiveLicenseCount",)]:
        assert "MIN_EVIDENCE_PERCENT = %d" % bar(key) in (HERE / (key.lower() + ".py")).read_text(), key


@pytest.mark.parametrize("key,total,gate,subject", THIN)
def test_one_flagged_title_in_thousands_is_not_evaluated_not_a_pass(key, total, gate, subject):
    for flagged in (0, 1):
        body = {total: c(5000), gate: c(1), subject: c(flagged)}
        r = T[key](body)
        assert r["transformedResponse"][key] is None, (key, flagged)
        assert r["additionalInfo"]["dataCollection"]["status"] == "error"
        reason = r["additionalInfo"]["evaluation"]["failReasons"][0]
        assert "1 of 5000" in reason and "%d%%" % bar(key) in reason, reason
        assert r["additionalInfo"]["evaluation"]["passReasons"] == []


@pytest.mark.parametrize("key,total,gate,subject", THIN)
def test_the_bar_is_inclusive_at_the_minimum_and_surfaced(key, total, gate, subject):
    b = bar(key)
    below = T[key]({total: c(100), gate: c(b - 1), subject: c(0)})["transformedResponse"]
    assert below[key] is None and below["minimumEvidencePercent"] == b and below["evidencePercent"] == float(b - 1)
    at = T[key]({total: c(100), gate: c(b), subject: c(0)})["transformedResponse"]
    assert at[key] == 0 and at["minimumEvidencePercent"] == b and at["evidencePercent"] == float(b)


@pytest.mark.parametrize("key,total,gate,subject", THIN)
def test_adequate_evidence_is_evaluated_and_the_text_states_the_evidence_count(key, total, gate, subject):
    ok = T[key]({total: c(100), gate: c(80), subject: c(0)})["additionalInfo"]["evaluation"]
    assert "80 of 100" in ok["passReasons"][0], ok
    bad = T[key]({total: c(100), gate: c(80), subject: c(5)})
    assert bad["transformedResponse"][key] == 5
    assert "80 of 100" in bad["additionalInfo"]["evaluation"]["failReasons"][0]


def test_license_active_is_not_evaluated_when_one_known_status_in_a_hundred():
    body = {"licenseTotal": c(100), "activeLicenses": c(1), "inactiveLicenses": c(0)}
    r = T["isLicenseActive"](body)
    assert r["transformedResponse"]["isLicenseActive"] is None
    reason = r["additionalInfo"]["evaluation"]["failReasons"][0]
    assert "1 of 100" in reason and "50%" in reason
    assert T["isLicenseActive"]({**body, "inactiveLicenses": c(1), "activeLicenses": c(0)})["transformedResponse"]["isLicenseActive"] is None


def test_license_active_is_evaluated_with_adequate_evidence_and_says_so():
    r = T["isLicenseActive"]({"licenseTotal": c(100), "activeLicenses": c(60), "inactiveLicenses": c(0)})
    assert r["transformedResponse"]["isLicenseActive"] is True
    assert r["transformedResponse"]["minimumEvidencePercent"] == 50 and r["transformedResponse"]["evidencePercent"] == 60.0
    assert "60 of 100 licence records carry a known status" in r["additionalInfo"]["evaluation"]["passReasons"][0]
    f = T["isLicenseActive"]({"licenseTotal": c(100), "activeLicenses": c(30), "inactiveLicenses": c(30)})
    assert f["transformedResponse"]["isLicenseActive"] is False
    assert "60 of 100 licence records carry a known status" in f["additionalInfo"]["evaluation"]["failReasons"][0]


@pytest.mark.parametrize("body", [{"activeLicenses": c(9), "inactiveLicenses": c(1)},
                                  {"licenseTotal": c(5), "activeLicenses": c(9), "inactiveLicenses": c(1)}])
def test_license_active_needs_the_total_and_refuses_known_above_total(body):
    assert value("isLicenseActive", body) is None


def test_inactive_license_count_is_not_evaluated_on_a_sliver_and_evaluated_with_adequate_evidence():
    assert value("inactiveLicenseCount", licences(total=100, active=1, inactive=0)) is None
    assert value("inactiveLicenseCount", licences(total=100, active=40, inactive=20)) == 20


# ---- Revision 3: actionable reasons ---------------------------------------------------------------------------
# Every not-evaluated result says what is absent and, when the customer can act, what to do. Verdicts are unchanged:
# only the wording and the recommendations differ.
ROOT = HERE.parent.parent.parent
CONTRADICTION = "Axonius returned counts that do not add up; no action is needed from you."
_SANDBOXED = {}


def runner(mode, key):
    if mode == "native":
        return T[key]
    if key not in _SANDBOXED:
        spec = importlib.util.spec_from_file_location("restricted_sandbox_axonius", ROOT / "tools" / "restricted_sandbox.py")
        sandbox = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sandbox)
        _SANDBOXED[key] = sandbox.load((HERE / (key.lower() + ".py")).read_text(), "<transformation>")["transform"]
    return _SANDBOXED[key]


MODES = ["native", "sandbox"]


def outcome(mode, key, body):
    result = runner(mode, key)(body)
    ev = result["additionalInfo"]["evaluation"]
    return result["transformedResponse"][key], " | ".join(ev["failReasons"]), ev["recommendations"]


def rec_text(recs):
    return " | ".join(recs)


def assert_no_operational_advice(recs):
    text = rec_text(recs).lower()
    assert "again later" not in text and "api key" not in text and "can query" not in text


NO_DEVICES_FETCHING = "Check that your device adapters are connected and fetching in Axonius."
URL_ADVICE = "Check the Axonius server URL is the instance address only (no /dashboard/... path) and that the API key and secret are valid"
CONNECT_EPP = "Connect your EPP/EDR tool on the Axonius Adapters page; this check runs once one is connected."
REGISTRY_FIX = ("Set an approval status on the software titles you have reviewed in the Axonius Software Registry; "
                "this check is measured once at least half of your titles have one.")
SOFTWARE_FIX = "Connect an adapter that reports installed software"

# (key, genuinely empty body, text the reason must carry, text the recommendation must carry)
EMPTY = [
    ("shadowSaaSAppsCount", {"discoveredApps": c(0), "shadowApps": c(0)},
     "has not discovered any SaaS applications", "Connect an identity provider or a browser or endpoint adapter"),
    ("isManagedBySSO", {"managedApps": c(0), "managedBySsoApps": c(0)},
     "has no managed SaaS applications", "Connect your SSO or identity provider adapter"),
    ("excessiveWritePermissionExtensionsCount", {"extensionTotal": c(0), "extensionsWithPermissions": c(0), "writeExtensions": c(0)},
     "has not discovered any extensions", "Connect the SaaS and identity adapters"),
    ("softwareEndOfLifeCount", {"softwareTotal": c(0), "softwareWithEolStatus": c(0), "endOfLifeSoftware": c(0)},
     "has no software titles", SOFTWARE_FIX),
    ("softwareEndOfSupportCount", {"softwareTotal": c(0), "softwareWithEolStatus": c(0), "endOfSupportSoftware": c(0)},
     "has no software titles", SOFTWARE_FIX),
    ("unapprovedSoftwareCount", {"softwareTotal": c(0), "softwareWithStatus": c(0), "notApprovedSoftware": c(0)},
     "has no software titles", SOFTWARE_FIX),
    ("riskAcceptedSoftwareCount", {"softwareTotal": c(0), "softwareWithStatus": c(0), "riskAcceptedSoftware": c(0)},
     "has no software titles", SOFTWARE_FIX),
    ("missingAgentDevicesCount", devices(scope=0, without=0),
     "no in-scope computers", NO_DEVICES_FETCHING),
    ("isEPPDeployed", devices(scope=0, without=0),
     "no in-scope computers", NO_DEVICES_FETCHING),
    ("inactiveLicenseCount", licences(total=0, active=0, inactive=0),
     "holds no licence records", "Connect the adapters that report your software licences"),
    ("isLicenseActive", licences(total=0, active=0, inactive=0),
     "holds no licence records", "Connect the adapters that report your software licences"),
]

# (key, contradictory body)
CONTRADICTORY = [
    ("shadowSaaSAppsCount", {"discoveredApps": c(5), "shadowApps": c(6)}),
    ("shadowSaaSAppsCount", {"discoveredApps": c(0), "shadowApps": c(2)}),
    ("isManagedBySSO", {"managedApps": c(3), "managedBySsoApps": c(4)}),
    ("isManagedBySSO", {"managedApps": c(0), "managedBySsoApps": c(1)}),
    ("excessiveWritePermissionExtensionsCount", {"extensionTotal": c(100), "extensionsWithPermissions": c(3), "writeExtensions": c(4)}),
    ("excessiveWritePermissionExtensionsCount", {"extensionTotal": c(10), "extensionsWithPermissions": c(11), "writeExtensions": c(0)}),
    ("softwareEndOfLifeCount", {"softwareTotal": c(100), "softwareWithEolStatus": c(3), "endOfLifeSoftware": c(4)}),
    ("softwareEndOfSupportCount", {"softwareTotal": c(100), "softwareWithEolStatus": c(3), "endOfSupportSoftware": c(101)}),
    ("unapprovedSoftwareCount", {"softwareTotal": c(100), "softwareWithStatus": c(3), "notApprovedSoftware": c(4)}),
    ("riskAcceptedSoftwareCount", {"softwareTotal": c(10), "softwareWithStatus": c(11), "riskAcceptedSoftware": c(0)}),
    ("missingAgentDevicesCount", devices(scope=3, without=4)),
    ("isEPPDeployed", devices(scope=3, without=4)),
    ("inactiveLicenseCount", licences(total=5, active=4, inactive=3)),
    ("isLicenseActive", licences(total=5, active=4, inactive=3)),
]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,body,absent,action", EMPTY)
def test_a_genuinely_empty_read_says_what_is_absent_and_what_to_do(mode, key, body, absent, action):
    result, fail, recs = outcome(mode, key, body)
    assert result is None
    assert absent in fail, fail
    assert any(action in r for r in recs), recs
    assert "contradict" not in fail and "was read" not in fail and "were read" not in fail, fail
    assert_no_operational_advice(recs)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,body", CONTRADICTORY)
def test_counts_that_contradict_each_other_need_no_action_from_the_customer(mode, key, body):
    result, fail, recs = outcome(mode, key, body)
    assert result is None
    assert fail == CONTRADICTION
    assert recs == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,body", [
    ("unapprovedSoftwareCount", {"softwareTotal": c(40), "softwareWithStatus": c(0), "notApprovedSoftware": c(0)}),
    ("riskAcceptedSoftwareCount", {"softwareTotal": c(40), "softwareWithStatus": c(0), "riskAcceptedSoftware": c(0)}),
])
def test_software_registry_not_in_use_says_so_and_how_to_start(mode, key, body):
    result, fail, recs = outcome(mode, key, body)
    assert result is None
    assert fail == ("Axonius read 40 software titles but none has an approval status (Approved, Not Approved or Risk Accepted), "
                    "so this cannot be counted yet. This is not a read error.")
    assert recs == [REGISTRY_FIX]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,body", [
    ("unapprovedSoftwareCount", {"softwareTotal": c(100), "softwareWithStatus": c(20), "notApprovedSoftware": c(1)}),
    ("riskAcceptedSoftwareCount", {"softwareTotal": c(100), "softwareWithStatus": c(20), "riskAcceptedSoftware": c(1)}),
])
def test_software_registry_sparsely_used_keeps_its_reason_and_adds_a_recommendation(mode, key, body):
    result, fail, recs = outcome(mode, key, body)
    assert result is None
    assert "Only 20 of 100 titles carry an approval status (20.0%), below the 50% needed" in fail
    assert recs == [REGISTRY_FIX]


# enrichment absent or sparse: plain wording and an action
ENRICHMENT = [
    ("softwareEndOfLifeCount", "softwareWithEolStatus", "endOfLifeSoftware", "softwareTotal", "end-of-life data", "software catalog enrichment is enabled"),
    ("softwareEndOfSupportCount", "softwareWithEolStatus", "endOfSupportSoftware", "softwareTotal", "lifecycle data", "software catalog enrichment is enabled"),
    ("excessiveWritePermissionExtensionsCount", "extensionsWithPermissions", "writeExtensions", "extensionTotal", "its permissions", "supplies extension permissions"),
    ("inactiveLicenseCount", None, None, None, "an active or inactive status", "supplies licence status"),
    ("isLicenseActive", None, None, None, "an active or inactive status", "supplies licence status"),
]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,gate,subject,total,phrase,action", ENRICHMENT)
def test_absent_enrichment_is_plain_and_actionable(mode, key, gate, subject, total, phrase, action):
    if gate is None:
        body = licences(total=20, active=0, inactive=0)
        thin = licences(total=100, active=10, inactive=5)
    else:
        body = {total: c(100), gate: c(0), subject: c(0)}
        thin = {total: c(100), gate: c(2), subject: c(0)}
    for case in (body, thin):
        result, fail, recs = outcome(mode, key, case)
        assert result is None
        assert "enrichment" not in fail and "catalog enrichment is absent" not in fail
        assert any(action in r for r in recs), (key, recs)
        assert_no_operational_advice(recs)
    assert phrase in outcome(mode, key, body)[1]
    assert "This is not a read error." in outcome(mode, key, body)[1]


def test_end_of_support_fail_names_titles_with_catalog_lifecycle_data():
    body = {"softwareTotal": c(100), "softwareWithEolStatus": c(60), "endOfSupportSoftware": c(3)}
    text = fail_text("softwareEndOfSupportCount", body)
    assert text == "3 of 100 software titles have an installed version past end of support (60 of 100 titles have catalog lifecycle data)"
    assert "end-of-life flag" not in text
    assert "60 of 100 titles have catalog lifecycle data" in reasons("softwareEndOfSupportCount", dict(body, endOfSupportSoftware=c(0)))[0][0]


# the adapter list: a valid empty list is not the same as an answer that is not an adapter list
ADAPTER_CHECKS = ["isEPPConfigured", "isEPPDeployed", "missingAgentDevicesCount", "headlessAgentDevicesCount"]


def with_adapters(key, node):
    if key == "isEPPConfigured":
        return node
    if key == "headlessAgentDevicesCount":
        return headless(node, headlessCrowdStrike=0)
    return devices(adapters=node, scope=10, without=1)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", ADAPTER_CHECKS)
@pytest.mark.parametrize("empty", [{"adapters": []}, []])
def test_a_valid_empty_adapter_list_says_no_adapters_and_how_to_connect(mode, key, empty):
    result, fail, recs = outcome(mode, key, with_adapters(key, empty))
    assert result is None
    assert fail == "Axonius returned no adapters, so the EPP/EDR connection cannot be checked"
    assert recs == [CONNECT_EPP]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", ADAPTER_CHECKS)
@pytest.mark.parametrize("malformed", ["<html><head><title>405 Not Allowed</title></head></html>", {"message": "nope"},
                                       {"adapters": "junk"}, [1, 2], {"adapters": [{"id": "x"}]}])
def test_an_answer_that_is_not_an_adapter_list_points_at_the_server_address(mode, key, malformed):
    result, fail, recs = outcome(mode, key, with_adapters(key, malformed))
    assert result is None
    assert fail == "Axonius returned something other than an adapter list"
    assert recs == [URL_ADVICE]


@pytest.mark.parametrize("mode", MODES)
def test_an_html_body_for_the_adapter_check_that_reads_it_directly_points_at_the_address(mode):
    result, fail, recs = outcome(mode, "isEPPConfigured", "<html><body>Not Found</body></html>")
    assert result is None and fail == "Axonius returned something other than an adapter list" and recs == [URL_ADVICE]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", ["isEPPDeployed", "missingAgentDevicesCount", "headlessAgentDevicesCount"])
def test_no_connected_epp_adapter_says_how_to_connect_one(mode, key):
    result, fail, recs = outcome(mode, key, with_adapters(key, NO_EPP))
    assert result is None
    assert "No EPP/EDR adapter is connected" in fail
    assert recs == [CONNECT_EPP]


@pytest.mark.parametrize("mode", MODES)
def test_headless_with_no_installed_software_asks_for_device_adapters(mode):
    result, fail, recs = outcome(mode, "headlessAgentDevicesCount", headless(with_software=0, headlessCrowdStrike=0))
    assert result is None and "lists installed software" in fail and "was read" not in fail
    assert recs and NO_DEVICES_FETCHING in recs[0]
    assert_no_operational_advice(recs)


@pytest.mark.parametrize("mode", MODES)
def test_the_contract_check_points_at_the_address_when_the_answer_is_not_the_about_page(mode):
    for body in ("<html><body>Not Found</body></html>", {"message": "nope"}, {"data": {"attributes": {}}}, []):
        result, fail, recs = outcome(mode, "confirmedLicensePurchased", body)
        assert result is None and recs == [URL_ADVICE], (body, fail, recs)
        assert fail.startswith("Axonius returned something other than the About answer")


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("attrs", [{"Installed Version": "1_0"}, {"Contract Expiry Date": "soon"}])
def test_the_contract_check_says_where_to_find_a_missing_or_unreadable_date(mode, attrs):
    result, fail, recs = outcome(mode, "confirmedLicensePurchased", {"data": {"attributes": attrs}})
    assert result is None and "Contract Expiry Date" in fail
    assert len(recs) == 1 and "About page" in recs[0]
    assert_no_operational_advice(recs)


# an unreadable count: the reason carries the HTTP status, the recommendation matches the cause
FAMILIES = [
    ("shadowSaaSAppsCount", {"discoveredApps": c(10), "shadowApps": c(2)}, "shadowApps", "SaaS applications"),
    ("isManagedBySSO", {"managedApps": c(10), "managedBySsoApps": c(2)}, "managedBySsoApps", "SaaS applications"),
    ("excessiveWritePermissionExtensionsCount", {"extensionTotal": c(10), "extensionsWithPermissions": c(9), "writeExtensions": c(1)}, "writeExtensions", "extensions"),
    ("softwareEndOfLifeCount", {"softwareTotal": c(10), "softwareWithEolStatus": c(9), "endOfLifeSoftware": c(1)}, "endOfLifeSoftware", "software"),
    ("softwareEndOfSupportCount", {"softwareTotal": c(10), "softwareWithEolStatus": c(9), "endOfSupportSoftware": c(1)}, "endOfSupportSoftware", "software"),
    ("unapprovedSoftwareCount", {"softwareTotal": c(10), "softwareWithStatus": c(9), "notApprovedSoftware": c(1)}, "notApprovedSoftware", "software"),
    ("riskAcceptedSoftwareCount", {"softwareTotal": c(10), "softwareWithStatus": c(9), "riskAcceptedSoftware": c(1)}, "riskAcceptedSoftware", "software"),
    ("inactiveLicenseCount", licences(total=10, active=8, inactive=2), "inactiveLicenses", "licences"),
    ("isLicenseActive", licences(total=10, active=8, inactive=2), "inactiveLicenses", "licences"),
    ("missingAgentDevicesCount", devices(scope=10, without=2), "devicesWithoutEpp", "devices"),
    ("isEPPDeployed", devices(scope=10, without=2), "devicesWithoutEpp", "devices"),
    ("headlessAgentDevicesCount", headless(headlessCrowdStrike=0), "headlessCrowdStrike", "devices"),
]
FAILURES = [
    (401, "HTTP 401", "Check that the Axonius API key and secret are valid"),
    (403, "HTTP 403", "Check that the Axonius API key can query %s"),
    (408, "HTTP 408", "Run the check again later"),
    (429, "HTTP 429", "Run the check again later"),
    (500, "HTTP 500", "Run the check again later"),
    (502, "HTTP 502", "Run the check again later"),
    (503, "HTTP 503", "Run the check again later"),
    (504, "HTTP 504", "Run the check again later"),
    (404, "HTTP 404", URL_ADVICE),
    (405, "HTTP 405", URL_ADVICE),
]
REACHABLE = "Check that the Axonius server URL is reachable; if it is, run the check again later."


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,base,broken,noun", FAMILIES)
@pytest.mark.parametrize("status,shown,advice", FAILURES)
def test_a_failed_count_step_carries_its_status_and_the_matching_advice(mode, key, base, broken, noun, status, shown, advice):
    body = dict(base)
    body[broken] = marker(status)
    result, fail, recs = outcome(mode, key, body)
    assert result is None
    assert shown in fail, fail
    assert recs == [advice % noun if "%s" in advice else advice], recs


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,base,broken,noun", FAMILIES)
def test_a_step_that_failed_without_a_status_or_never_ran_is_told_apart(mode, key, base, broken, noun):
    body = dict(base)
    body[broken] = {"apiResponse": {"stepError": True, "errorSummary": "timed out"}}
    result, fail, recs = outcome(mode, key, body)
    assert result is None and "the call failed" in fail and recs == [REACHABLE]
    del body[broken]
    result, fail, recs = outcome(mode, key, body)
    assert result is None and "no answer" in fail
    assert recs == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,base,broken,noun", FAMILIES)
@pytest.mark.parametrize("shape", ["wrapped", "unwrapped"])
@pytest.mark.parametrize("status,shown,advice", FAILURES[:3] + FAILURES[-2:])
def test_the_failed_step_marker_is_read_wrapped_or_not(mode, key, base, broken, noun, shape, status, shown, advice):
    body = dict(base)
    body[broken] = marker(status) if shape == "wrapped" else {"stepError": True, "statusCode": status}
    result, fail, recs = outcome(mode, key, body)
    assert result is None and shown in fail
    assert recs == [advice % noun if "%s" in advice else advice]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,base,broken,noun", FAMILIES[:2])
@pytest.mark.parametrize("status", [0, 200, 302])
def test_a_marker_status_below_400_is_not_printed_as_an_http_error(mode, key, base, broken, noun, status):
    body = dict(base)
    body[broken] = marker(status)
    result, fail, recs = outcome(mode, key, body)
    assert result is None and "the call failed" in fail and "HTTP" not in fail
    assert recs == ([URL_ADVICE] if status == 302 else [])


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key,base,broken,noun", FAMILIES)
@pytest.mark.parametrize("junk", [{"message": "Too Many Requests"}, {"errors": [{"error": "Forbidden"}]}, {}])
def test_an_error_body_that_is_not_a_count_gets_no_address_advice(mode, key, base, broken, noun, junk):
    body = dict(base)
    body[broken] = junk
    result, fail, recs = outcome(mode, key, body)
    assert result is None and "not a count" in fail and recs == []
    body[broken] = "<html>Not Found</html>"
    assert outcome(mode, key, body)[2] == [URL_ADVICE]


@pytest.mark.parametrize("mode", MODES)
def test_two_failed_steps_name_both_and_do_not_repeat_advice(mode):
    body = {"discoveredApps": marker(429), "shadowApps": marker(503)}
    result, fail, recs = outcome(mode, "shadowSaaSAppsCount", body)
    assert result is None
    assert "discovered SaaS applications (HTTP 429)" in fail and "shadow SaaS applications (HTTP 503)" in fail
    assert recs == ["Run the check again later"]


@pytest.mark.parametrize("mode", MODES)
def test_a_failed_adapter_list_read_is_named(mode):
    body = devices()
    body["adapterList"] = marker(403)
    result, fail, recs = outcome(mode, "isEPPDeployed", body)
    assert result is None and fail == "The adapter list was not read (HTTP 403)"
    assert recs == ["Check that the Axonius API key can query adapters"]
    for node in ({"stepError": True, "statusCode": 429}, {"apiResponse": {"stepError": True}}):
        body["adapterList"] = node
        result, fail, recs = outcome(mode, "isEPPDeployed", body)
        assert result is None and fail.startswith("The adapter list was not read")
    del body["adapterList"]
    result, fail, recs = outcome(mode, "isEPPDeployed", body)
    assert fail == "The adapter list was not read (no answer)" and recs == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", ["isEPPConfigured", "isEPPDeployed", "missingAgentDevicesCount", "headlessAgentDevicesCount"])
@pytest.mark.parametrize("node,fail,recs", [
    ({"stepError": True, "statusCode": 401}, "The adapter list was not read (HTTP 401)", ["Check that the Axonius API key and secret are valid"]),
    ({"apiResponse": {"stepError": True, "statusCode": 403}}, "The adapter list was not read (HTTP 403)", ["Check that the Axonius API key can query adapters"]),
    ({"stepError": True, "statusCode": 429}, "The adapter list was not read (HTTP 429)", ["Run the check again later"]),
    ({"stepError": True, "statusCode": 500}, "The adapter list was not read (HTTP 500)", ["Run the check again later"]),
    ({"stepError": True}, "The adapter list was not read (the call failed)", [REACHABLE]),
    (None, "The adapter list was not read (no answer)", []),
])
def test_every_adapter_check_reads_a_failed_adapter_step_the_same_way(mode, key, node, fail, recs):
    if key == "isEPPConfigured":
        body = {"adapterList": node}
    else:
        body = with_adapters(key, node)
        body["adapterList"] = node
    assert outcome(mode, key, body) == (None, fail, recs)


@pytest.mark.parametrize("mode", MODES)
def test_the_direct_adapter_check_treats_an_empty_body_as_no_answer(mode):
    assert outcome(mode, "isEPPConfigured", {}) == (None, "The adapter list was not read (no answer)", [])
    assert outcome(mode, "isEPPConfigured", {"adapterList": {"adapters": []}})[1] == "Axonius returned no adapters, so the EPP/EDR connection cannot be checked"
    assert outcome(mode, "isEPPConfigured", {"adapterList": ADAPTERS})[0] is True


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("body,fail,recs", [
    ({"stepError": True, "statusCode": 401}, "The About answer was not read (HTTP 401)", ["Check that the Axonius API key and secret are valid"]),
    ({"apiResponse": {"stepError": True, "statusCode": 403}}, "The About answer was not read (HTTP 403)", ["Check that the Axonius API key can query the instance settings"]),
    ({"apiResponse": {"stepError": True, "statusCode": 429}}, "The About answer was not read (HTTP 429)", ["Run the check again later"]),
    ({"stepError": True, "statusCode": 503}, "The About answer was not read (HTTP 503)", ["Run the check again later"]),
    ({"stepError": True}, "The About answer was not read (the call failed)", [REACHABLE]),
    (None, "The About answer was not read (no answer)", []),
    ("", "The About answer was not read (no answer)", []),
])
def test_a_failed_about_step_is_named_with_its_status(mode, body, fail, recs):
    assert outcome(mode, "confirmedLicensePurchased", body) == (None, fail, recs)



@pytest.mark.parametrize("mode", MODES)
def test_headless_failed_tool_read_gets_advice(mode):
    body = headless(TWO, headlessCrowdStrike=0)
    body["headlessCiscoAmp"] = marker(429)
    result, fail, recs = outcome(mode, "headlessAgentDevicesCount", body)
    assert result is None and "Cisco Secure Endpoint (HTTP 429)" in fail
    assert recs == ["Run the check again later"]


def test_headless_pass_says_unconnected_tools_were_not_checked():
    ok = reasons("headlessAgentDevicesCount", headless(TWO, headlessCrowdStrike=0, headlessCiscoAmp=0))[0][0]
    assert ok.endswith("across 64 computers listing installed software. Tools not connected to Axonius were not checked.")


def test_a_clean_read_recommends_nothing_to_rerun():
    # No pass or fail recommendation tells the customer to run the check again.
    bodies = [("isEPPDeployed", devices(scope=100, without=20)), ("shadowSaaSAppsCount", {"discoveredApps": c(50), "shadowApps": c(30)}),
              ("isLicenseActive", licences(total=10, active=8, inactive=2)), ("confirmedLicensePurchased", about(days_from_now(-3))),
              ("isEPPConfigured", NO_EPP), ("headlessAgentDevicesCount", headless(headlessCrowdStrike=4))]
    for key, body in bodies:
        assert "again later" not in rec_text(reasons(key, body)[3]), key


# ---- isLicenseActive bar: 100, any inactive record with a known status fails ---------------------------------
@pytest.mark.parametrize("mode", MODES)
def test_license_wording_is_grammatical_for_one_record(mode):
    one = outcome(mode, "isLicenseActive", licences(total=1, active=1, inactive=0))
    assert one[0] is True
    assert reasons("isLicenseActive", licences(total=1, active=1, inactive=0))[0][0].startswith("The 1 licence record with a known status is active")
    bad = outcome(mode, "isLicenseActive", licences(total=1, active=0, inactive=1))
    assert bad[0] is False and bad[1].startswith("1 of 1 licence record with a known status is not active")
    assert outcome(mode, "isLicenseActive", licences(total=100, active=99, inactive=1))[1].startswith("1 of 100 licence records with a known status are not active")


@pytest.mark.parametrize("mode", MODES)
def test_license_bar_100_any_inactive_record_fails(mode):
    assert outcome(mode, "isLicenseActive", licences(total=100, active=99, inactive=1))[0] is False
    assert outcome(mode, "isLicenseActive", licences(total=100, active=91, inactive=9))[0] is False
    assert outcome(mode, "isLicenseActive", licences(total=100, active=60, inactive=0))[0] is True
    fail = outcome(mode, "isLicenseActive", licences(total=100, active=99, inactive=1))[1]
    assert fail.startswith("1 of 100 licence records with a known status are not active")
