"""NinjaOne SaaS Backup (formerly Dropsuite): both transforms, synthetic bodies only.

The input is the merged output of the Integration-Service workflow getProtectedWorkloads: one key per workload
(a bare list of items, or {"stepError": true, ...} when that read failed), paginationStats.<key>.paginationTruncated
per workload, and a top-level paginationTruncated when any read was cut at maxPages. Item fields follow the
documented workload summaries (https://www.ninjaone.com/docs/backup/saas-backup/getting-started/rest-api-reference/);
every id, timestamp and value here is invented.

Fail closed: a missing, error, refused, partial or unrecognised body reads None, never True and never False.
Every case runs twice: plain Python and the production RestrictedPython sandbox.
"""
import copy
import importlib.util
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))

ENABLED = "isBackupEnabled"
STALE = "staleProtectionJobsCount"
KEYS = [ENABLED, STALE]
FILES = {ENABLED: "isbackupenabled", STALE: "staleprotectionjobscount"}
WORKLOADS = ["calendars", "onedrives", "sharepointDomains", "teamsAndGroupsDomains", "sharedDriveDomains",
             "googleDrives"]


def load_plain(key):
    spec = importlib.util.spec_from_file_location("dropsuite_" + FILES[key], HERE / (FILES[key] + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform


def load_sandbox(key):
    from restricted_sandbox import load as sandbox_load
    ns = sandbox_load((HERE / (FILES[key] + ".py")).read_text(), FILES[key] + ".py")
    return ns["transform"]


RUNNERS = {}
for _k in KEYS:
    RUNNERS[(_k, "plain")] = load_plain(_k)
try:
    import RestrictedPython  # noqa: F401
    for _k in KEYS:
        RUNNERS[(_k, "sandbox")] = load_sandbox(_k)
    MODES = ["plain", "sandbox"]
except ImportError:  # the CI sandbox job installs it; locally it may be absent
    if os.environ.get("CI"):
        raise  # in CI a missing sandbox must fail the run, not silently skip the production-mode cases
    MODES = ["plain"]


def run(key, mode, payload):
    return RUNNERS[(key, mode)](payload)


def value(key, mode, payload):
    return run(key, mode, payload)["transformedResponse"][key]


def iso(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def calendar(n, days_ago=1, errors="", deactivated=None):
    return {"id": n, "email": "user%d@example.test" % n, "calendar_schedule_count": 10,
            "last_backup": None if days_ago is None else iso(days_ago), "errors": errors,
            "deactivated_since": deactivated, "current_backup_status": "Completed", "added_on": iso(400)}


def onedrive(n, days_ago=1, errors="", deactivated=None):
    return {"id": n, "email": "user%d@example.test" % n, "file_count": 5,
            "last_backup": None if days_ago is None else iso(days_ago), "storage": 1000, "errors": errors,
            "deactivated_since": deactivated, "last_activity": "2026-01-01", "current_backup_status": "Running",
            "added_on": iso(400)}


def domain(n, days_ago=1, errors="", deactivated=None):
    return {"id": n, "domain_name": "tenant%d.example.test" % n, "site_count": 3, "file_count": 30,
            "storage": 5000, "last_backup": None if days_ago is None else iso(days_ago), "errors": errors,
            "deactivated_since": deactivated, "added_on": iso(400)}


def google_drive(n, days_ago=1):
    return {"drive_account_id": n, "email_account_id": n + 1, "gd_tenant": "T0000000", "gd_drive_type": "g_drive",
            "file_count": 7, "storage": 700, "last_backup": None if days_ago is None else iso(days_ago),
            "added_on": iso(400)}


def shared_drive(n, days_ago=1, errors="", deactivated=None):
    return {"id": n, "sd_domain": "tenant%d.example.test" % n, "file_count": 30, "storage": 5000,
            "last_backup": None if days_ago is None else iso(days_ago), "errors": errors,
            "deactivated_since": deactivated, "added_on": iso(400), "last_sd_domain_backup_id": 900 + n}


def body(**lists):
    """The merged workflow output. Workloads not given are complete and empty."""
    out = {"paginationStats": {}}
    for name in WORKLOADS:
        out[name] = lists.get(name, [])
        out["paginationStats"][name] = {"paginationTruncated": False}
    return out


def failed(status=401):
    return {"stepError": True, "statusCode": status, "errorSummary": "the vendor returned HTTP %d" % status}


def truncate(b, name):
    b["paginationStats"][name] = {"paginationTruncated": True}
    b["paginationTruncated"] = True
    return b


HEALTHY = body(calendars=[calendar(1), calendar(2, deactivated=iso(30), days_ago=60)],
               onedrives=[onedrive(3)], sharepointDomains=[domain(4)], teamsAndGroupsDomains=[domain(5)],
               sharedDriveDomains=[domain(6)], googleDrives=[google_drive(7)])

NO_EVIDENCE = [None, {}, "{}", "", b"", "not json", [], [{"x": 1}], {"hello": "world"},
               {"foo": {"bar": [1, 2, 3]}}, {"data": []}, {"calendars": "nope"},
               {"errors": {"user": ["invalid token"]}},
               {"statusCode": 401, "error": "Unauthorized"},
               {"statusCode": 403, "error": "Forbidden"},
               {"error": True, "errorType": "authentication", "statusCode": 401},
               {"error": True, "errorType": "pagination_incomplete", "statusCode": 502},
               {"vendorErrorAsResponse": {"status": 403, "bodyContains": "x", "body": "{}"}},
               {"apiResponse": {"error": True, "statusCode": 500}},
               {"error": True, "errorType": "workflow_misconfigured", "statusCode": 500}]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("payload", NO_EVIDENCE, ids=lambda b: str(b)[:40])
def test_no_evidence_reads_none(key, mode, payload):
    out = run(key, mode, payload)
    assert out["transformedResponse"][key] is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", KEYS)
def test_refused_call_says_check_the_tokens(key, mode):
    out = run(key, mode, {"statusCode": 401, "error": "Unauthorized"})
    assert out["transformedResponse"][key] is None
    assert out["additionalInfo"]["dataCollection"]["errorCode"] == "permission_not_granted"
    every = {n: failed(401) for n in WORKLOADS}
    every["paginationStats"] = {n: {"paginationTruncated": False} for n in WORKLOADS}
    out = run(key, mode, every)
    assert out["transformedResponse"][key] is None
    assert out["additionalInfo"]["dataCollection"]["errorCode"] == "permission_not_granted"


# pass -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
def test_healthy_organization_passes_both(mode):
    for wrapped in (HEALTHY, json.dumps(HEALTHY), json.dumps(HEALTHY).encode("utf-8"), {"apiResponse": HEALTHY},
                    {"validation": {"status": "valid"}, "data": HEALTHY}, {"response": {"result": HEALTHY}}):
        assert value(ENABLED, mode, wrapped) is True
        assert value(STALE, mode, wrapped) == 0
    out = run(STALE, mode, HEALTHY)
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name,item", [("calendars", calendar(1)), ("onedrives", onedrive(1)),
                                       ("sharepointDomains", domain(1)), ("teamsAndGroupsDomains", domain(1)),
                                       ("sharedDriveDomains", domain(1)), ("googleDrives", google_drive(1))])
def test_one_backed_up_item_in_any_workload_is_enough(mode, name, item):
    assert value(ENABLED, mode, body(**{name: [item]})) is True
    assert value(STALE, mode, body(**{name: [item]})) == 0


# fail -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
def test_active_items_without_a_backup_are_false_and_counted(mode):
    b = body(calendars=[calendar(1, days_ago=None)], onedrives=[onedrive(2, days_ago=None)],
             googleDrives=[google_drive(3, days_ago=None)])
    out = run(ENABLED, mode, b)
    assert out["transformedResponse"][ENABLED] is False
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert value(STALE, mode, b) == 3


@pytest.mark.parametrize("mode", MODES)
def test_old_unreadable_future_and_errored_items_are_stale(mode):
    bad_time = onedrive(4)
    bad_time["last_backup"] = "07/29/2026 04:16"
    b = body(calendars=[calendar(1, days_ago=8), calendar(2, days_ago=6)],
             onedrives=[onedrive(3, errors={"host": "unreachable"}), bad_time],
             sharepointDomains=[domain(5, errors="quota exceeded"), domain(6, errors="  ")],
             teamsAndGroupsDomains=[domain(7, days_ago=-30)],
             googleDrives=[google_drive(8, days_ago=30)])
    out = run(STALE, mode, b)
    assert out["transformedResponse"][STALE] == 6
    stale = " ".join(out["transformedResponse"]["staleItems"])
    for label in ("Calendars 1", "OneDrive 3", "OneDrive 4", "SharePoint domains 5", "Teams and Groups domains 7",
                  "Google Drives 8"):
        assert label in stale, label
    assert "Calendars 2" not in stale and "domains 6" not in stale
    assert "example.test" not in json.dumps(out)  # items are named by id, never by address
    # backups exist (calendar 2, sharepoint 6 and others), so backup is enabled
    assert value(ENABLED, mode, b) is True


@pytest.mark.parametrize("mode", MODES)
def test_deactivated_items_are_not_judged(mode):
    b = body(calendars=[calendar(1, days_ago=None, deactivated=iso(10))], onedrives=[onedrive(2)])
    assert value(STALE, mode, b) == 0
    assert value(ENABLED, mode, b) is True
    only_deactivated = body(calendars=[calendar(1, deactivated=iso(10))])
    assert value(ENABLED, mode, only_deactivated) is None  # no active population
    assert value(STALE, mode, only_deactivated) is None


# empty ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", KEYS)
def test_every_list_empty_is_not_measured(key, mode):
    out = run(key, mode, body())
    assert out["transformedResponse"][key] is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"


# partial / truncated / failed reads -------------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", WORKLOADS)
def test_a_truncated_read_is_none_for_the_count(mode, name):
    b = truncate(body(calendars=[calendar(1, days_ago=None)], onedrives=[onedrive(2)]), name)
    assert value(STALE, mode, b) is None


@pytest.mark.parametrize("mode", MODES)
def test_a_truncated_read_never_supplies_true(mode):
    b = truncate(body(googleDrives=[google_drive(1)]), "googleDrives")
    assert value(ENABLED, mode, b) is None


@pytest.mark.parametrize("mode", MODES)
def test_a_truncated_read_does_not_cancel_a_true_from_a_complete_one(mode):
    b = truncate(body(calendars=[calendar(1)], googleDrives=[google_drive(2, days_ago=None)]), "googleDrives")
    out = run(ENABLED, mode, b)
    assert out["transformedResponse"][ENABLED] is True
    assert "Google Drives: partial read" in out["additionalInfo"]["evaluation"]["passReasons"][0]
    assert value(STALE, mode, b) is None


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", KEYS)
def test_missing_pagination_status_is_partial(key, mode):
    b = body(calendars=[calendar(1, days_ago=None)])
    del b["paginationStats"]["calendars"]
    assert value(key, mode, b) is None
    b = body(calendars=[calendar(1)])
    del b["paginationStats"]
    assert value(key, mode, b) is None
    b = body(calendars=[calendar(1)])
    b["paginationStats"]["calendars"] = {"paginationTruncated": "false"}
    assert value(key, mode, b) is None


@pytest.mark.parametrize("mode", MODES)
def test_missing_workload_is_unread(mode):
    b = body(calendars=[calendar(1, days_ago=None)])
    del b["googleDrives"]  # the workflow stopped before the last step
    assert value(STALE, mode, b) is None
    assert value(ENABLED, mode, b) is None


@pytest.mark.parametrize("mode", MODES)
def test_one_failed_read_and_another_true(mode):
    b = body(calendars=[calendar(1)])
    b["onedrives"] = failed(401)
    out = run(ENABLED, mode, b)
    assert out["transformedResponse"][ENABLED] is True
    assert "OneDrive: the read failed (HTTP 401)" in out["additionalInfo"]["evaluation"]["passReasons"][0]
    assert value(STALE, mode, b) is None


@pytest.mark.parametrize("mode", MODES)
def test_one_failed_read_and_no_backup_elsewhere_is_none_not_false(mode):
    b = body(calendars=[calendar(1, days_ago=None)])
    b["sharepointDomains"] = failed(500)
    out = run(ENABLED, mode, b)
    assert out["transformedResponse"][ENABLED] is None
    assert "errorCode" not in out["additionalInfo"]["dataCollection"]


# error and unrecognised shapes ------------------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("bad", ["not-a-list", {"items": []}, 7, None])
def test_unrecognised_workload_value_is_unread(key, mode, bad):
    b = body(calendars=[calendar(1, days_ago=None)])
    b["onedrives"] = bad
    assert value(key, mode, b) is None


@pytest.mark.parametrize("mode", MODES)
def test_unreadable_entry_makes_its_workload_unread(mode):
    b = body(calendars=[calendar(1), "garbage"])
    assert value(STALE, mode, b) is None
    assert value(ENABLED, mode, b) is None
    b = body(calendars=[calendar(1), "garbage"], onedrives=[onedrive(2)])
    assert value(ENABLED, mode, b) is True  # a complete read elsewhere still proves it
    assert value(STALE, mode, b) is None


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", KEYS)
def test_processing_error_is_none(key, mode):
    class Boom(dict):
        def get(self, *a, **k):
            raise RuntimeError("boom")
    out = run(key, mode, Boom(calendars=[]))
    assert out["transformedResponse"][key] is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"


@pytest.mark.parametrize("key", KEYS)
def test_sandbox_and_plain_agree(key):
    for payload in ({}, HEALTHY, body()):
        assert len({json.dumps(value(key, mode, copy.deepcopy(payload))) for mode in MODES}) == 1


# review findings --------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("bad", ["", False, 0, "yesterday"])
def test_unreadable_deactivated_since_makes_its_workload_unread(mode, bad):
    stale_item = calendar(1, days_ago=30, deactivated=bad)
    only = body(calendars=[stale_item])
    assert value(STALE, mode, only) is None
    assert value(ENABLED, mode, only) is None
    other = body(calendars=[stale_item], onedrives=[onedrive(2)])
    assert value(STALE, mode, other) is None
    assert value(ENABLED, mode, other) is True


@pytest.mark.parametrize("mode", MODES)
def test_unparseable_last_backup_is_none_not_false_for_enabled(mode):
    item = onedrive(1)
    item["last_backup"] = "07/29/2026 04:16"
    b = body(onedrives=[item])
    out = run(ENABLED, mode, b)
    assert out["transformedResponse"][ENABLED] is None
    assert "unrecognised format" in out["additionalInfo"]["evaluation"]["failReasons"][0]
    assert value(STALE, mode, b) == 1


HEALTHY_BODY = body(calendars=[calendar(1)])


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("payload", [
    {"error": True, "statusCode": 500, "apiResponse": HEALTHY_BODY},
    {"vendorErrorAsResponse": {"status": 403}, "apiResponse": HEALTHY_BODY},
    {"statusCode": 401, "response": HEALTHY_BODY},
    {"validation": {"status": "invalid"}, "data": HEALTHY_BODY}], ids=lambda p: next(iter(p)))
def test_error_on_an_outer_envelope_is_not_lost(key, mode, payload):
    assert value(key, mode, payload) is None


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("depth", [4, 5, 6])
def test_error_flag_at_any_wrapper_depth_is_not_lost(key, mode, depth):
    payload = dict(HEALTHY_BODY, error=True, statusCode=500)
    for _ in range(depth):
        payload = {"response": payload}
    assert value(key, mode, payload) is None


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("zone", ["+00:99", "+24:00"])
def test_out_of_range_offset_is_unreadable(mode, zone):
    item = calendar(1)
    item["last_backup"] = iso(1)[:-5] + zone
    assert value(STALE, mode, body(calendars=[item])) == 1


@pytest.mark.parametrize("mode", MODES)
def test_seven_day_boundary(mode):
    inside = body(calendars=[calendar(1, days_ago=6.99)])
    outside = body(calendars=[calendar(1, days_ago=7.01)])
    assert value(STALE, mode, inside) == 0
    assert value(STALE, mode, outside) == 1
    assert value(ENABLED, mode, outside) is True  # a backup exists; recency is the count's job


def stamp(delta, form):
    t = datetime.now(timezone.utc) - delta
    if form == "nofrac":
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")
    if form == "bare":
        return t.strftime("%Y-%m-%dT%H:%M:%S")
    if form == "utc-offset":
        return t.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
    if form == "minus5":
        return (t - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%S.000-05:00")
    # +08:00 wall-clock of the same instant
    return (t + timedelta(hours=8)).strftime("%Y-%m-%dT%H:%M:%S.000+08:00")


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("form", ["nofrac", "bare", "utc-offset", "plus8", "minus5"])
def test_timestamp_forms_parse_to_the_same_instant(mode, form):
    recent = calendar(1)
    recent["last_backup"] = stamp(timedelta(days=1), form)
    old = calendar(2)
    old["last_backup"] = stamp(timedelta(days=7, hours=2), form)
    assert value(STALE, mode, body(calendars=[recent])) == 0
    assert value(ENABLED, mode, body(calendars=[recent])) is True
    # a +08:00 stamp read as UTC would look 8 hours newer, so 7d2h ago would wrongly pass
    assert value(STALE, mode, body(calendars=[old])) == 1


@pytest.mark.parametrize("mode", MODES)
def test_future_tolerance(mode):
    ok = body(calendars=[calendar(1, days_ago=-0.9)])
    over = body(calendars=[calendar(1, days_ago=-1.01)])
    assert value(ENABLED, mode, ok) is True
    assert value(STALE, mode, ok) == 0
    assert value(ENABLED, mode, over) is None
    assert value(STALE, mode, over) == 1


@pytest.mark.parametrize("mode", MODES)
def test_shared_drive_list_fields(mode):
    b = body(sharedDriveDomains=[shared_drive(1), shared_drive(2, days_ago=30),
                                 shared_drive(3, days_ago=60, deactivated=iso(5))])
    assert value(ENABLED, mode, b) is True
    out = run(STALE, mode, b)
    assert out["transformedResponse"][STALE] == 1
    assert "Shared Drive domains 2" in " ".join(out["transformedResponse"]["staleItems"])
