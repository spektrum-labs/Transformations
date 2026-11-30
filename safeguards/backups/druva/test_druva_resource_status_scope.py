"""Druva Resource Status transforms count every disabled backup set (2026-11-30).

isBackupEnabledForCriticalSystems and unprotectedResourcesCount read the ewResourceStatus report,
which keeps backup sets that may have been retired. Neither lastUpdatedTime (it freezes when a set is
disabled) nor resourceName (NAS share names repeat across storage accounts) proves a set is retired,
so every disabled row counts. Rows that look retired (an enabled row shares the resourceName, or
lastUpdatedTime is more than 30 days older than the newest non-future lastUpdatedTime in the report)
are only named in additionalFindings. All fixtures are synthetic: invented resource names and timestamps.
"""
import importlib.util
import pathlib

import pytest

HERE = pathlib.Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location("scope_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CRITICAL = load("isbackupenabledforcriticalsystems")
COUNT = load("unprotectedresourcescount")

NEW = "2026-11-30T04:00:41.000Z"
RECENT = "2026-11-20T04:00:00.000Z"  # 10 days before NEW
OLD = "2026-09-01T04:00:00.000Z"  # 90 days before NEW


def row(name, enabled, stamp=NEW, **extra):
    return dict({"resourceName": name, "backupset": name + "-set", "backupEnabled": "Yes" if enabled else "No",
                 "backupsetType": "Files", "lastUpdatedTime": stamp}, **extra)


def envelope(rows):
    return {"data": rows, "lastSyncTimestamp": NEW}


def run(rows):
    """(critical response, count response) for the same report."""
    return CRITICAL.transform(envelope(rows)), COUNT.transform(envelope(rows))


def summary(out):
    return out["transformedResponse"]


def findings(out):
    return out["additionalInfo"]["evaluation"]["additionalFindings"]


def test_a_set_disabled_long_ago_still_fails_and_is_named_as_likely_retired():
    # lastUpdatedTime freezes when a set is switched off, so age alone never clears it
    crit, count = run([row("srv-a", True), row("db", False, OLD)])
    assert summary(crit)["isBackupEnabledForCriticalSystems"] is False
    assert summary(crit)["resourcesNotBackupEnabledSample"] == ["db"]
    assert summary(count)["unprotectedResourcesCount"] == 1
    for out in (crit, count):
        s = summary(out)
        assert s["resourcesLikelyRetiredStale"] == 1 and s["resourcesLikelyRetiredSuperseded"] == 0
        assert s["resourcesReported"] == 2 and s["resourcesInScope"] == 2
        assert any("1 disabled backup sets not updated within 30 days" in f and "still counted" in f and "db" in f
                   for f in findings(out))


def test_recent_disabled_is_counted():
    crit, count = run([row("srv-a", True), row("srv-b", False, RECENT)])
    assert summary(crit)["isBackupEnabledForCriticalSystems"] is False
    assert summary(crit)["resourcesNotBackupEnabled"] == 1
    assert summary(crit)["resourcesNotBackupEnabledSample"] == ["srv-b"]
    assert summary(count)["unprotectedResourcesCount"] == 1
    assert crit["additionalInfo"]["evaluation"]["failReasons"] == ["1 of 2 active Druva backup sets do not report backupEnabled = Yes"]
    assert count["additionalInfo"]["evaluation"]["failReasons"] == [] and count["additionalInfo"]["evaluation"]["passReasons"] == ["1 of 2 active Druva backup sets are not backup-enabled"]
    assert findings(crit) == [] and findings(count) == []


def test_exactly_thirty_days_is_not_named_stale():
    edge = "2026-10-31T04:00:41.000Z"  # NEW minus exactly 30 days
    crit, count = run([row("srv-a", True), row("srv-b", False, edge)])
    assert summary(count)["unprotectedResourcesCount"] == 1
    assert summary(crit)["resourcesLikelyRetiredStale"] == 0


def test_a_shared_name_never_clears_a_disabled_set():
    # NAS share names repeat across storage accounts, so a name match with an enabled set proves nothing
    crit, count = run([row("SRV-A", True), row("  srv-a ", False, RECENT), row("srv-c", True)])
    assert summary(crit)["isBackupEnabledForCriticalSystems"] is False
    assert summary(count)["unprotectedResourcesCount"] == 1
    for out in (crit, count):
        s = summary(out)
        assert s["resourcesLikelyRetiredSuperseded"] == 1 and s["resourcesLikelyRetiredStale"] == 0
        assert any("share a resourceName with an enabled set" in f and "srv-a" in f for f in findings(out))


def test_superseded_label_wins_over_stale_and_blank_names_never_match():
    rows = [row("srv-a", True), row("srv-a", False, OLD), row("", True), row("", False, RECENT)]
    s = summary(COUNT.transform(envelope(rows)))
    assert s["resourcesLikelyRetiredSuperseded"] == 1 and s["resourcesLikelyRetiredStale"] == 0
    assert s["unprotectedResourcesCount"] == 2


@pytest.mark.parametrize("stamp", [None, "", "not-a-date", "2026-13-45T99:99:99Z", 12345])
def test_disabled_with_missing_or_garbage_time_is_counted(stamp):
    bad = row("srv-b", False)
    if stamp is None:
        del bad["lastUpdatedTime"]
    else:
        bad["lastUpdatedTime"] = stamp
    crit, count = run([row("srv-a", True), bad, row("srv-c", False, OLD)])
    assert summary(crit)["isBackupEnabledForCriticalSystems"] is False
    assert summary(crit)["resourcesNotBackupEnabledSample"] == ["srv-b", "srv-c"]
    assert summary(count)["unprotectedResourcesCount"] == 2
    assert summary(count)["resourcesLikelyRetiredStale"] == 1  # only the genuinely old one is named


def test_no_parseable_time_names_only_shared_names():
    rows = [row("srv-a", True, "junk"), row("srv-a", False, "junk"), row("srv-b", False, "junk")]
    s = summary(COUNT.transform(envelope(rows)))
    assert s["resourcesLikelyRetiredSuperseded"] == 1 and s["resourcesLikelyRetiredStale"] == 0
    assert s["unprotectedResourcesCount"] == 2


def test_reference_is_the_reports_newest_time_not_the_clock():
    # every row is years old relative to today; the report's own newest row is the reference
    rows = [row("srv-a", True, "2020-06-01T00:00:00.000Z"), row("srv-b", False, "2020-05-25T00:00:00.000Z"),
            row("srv-c", False, "2020-01-01T00:00:00.000Z")]
    s = summary(COUNT.transform(envelope(rows)))
    assert s["unprotectedResourcesCount"] == 2 and s["resourcesLikelyRetiredStale"] == 1


def test_all_enabled_passes():
    crit, count = run([row("srv-a", True), row("srv-b", True, OLD)])
    assert summary(crit)["isBackupEnabledForCriticalSystems"] is True
    assert summary(count)["unprotectedResourcesCount"] == 0
    for out in (crit, count):
        assert summary(out)["resourcesLikelyRetiredStale"] == 0 and summary(out)["resourcesLikelyRetiredSuperseded"] == 0
        assert findings(out) == []
        assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert "All 2 active Druva backup sets" in crit["additionalInfo"]["evaluation"]["passReasons"][0]


def test_all_disabled_counts_every_set():
    rows = [row("srv-a", False, NEW), row("srv-b", False, OLD), row("srv-c", False, OLD)]
    crit, count = run(rows)
    assert summary(crit)["isBackupEnabledForCriticalSystems"] is False
    assert summary(crit)["resourcesNotBackupEnabledSample"] == ["srv-a", "srv-b", "srv-c"]
    assert summary(count)["unprotectedResourcesCount"] == 3
    assert summary(count)["resourcesLikelyRetiredStale"] == 2
    assert count["additionalInfo"]["evaluation"]["passReasons"] == ["3 of 3 active Druva backup sets are not backup-enabled"]


def test_finding_samples_are_capped_at_ten():
    rows = [row("keep", True)] + [row("old-%02d" % i, False, OLD) for i in range(15)]
    out = COUNT.transform(envelope(rows))
    (finding,) = findings(out)
    assert finding.startswith("15 disabled backup sets not updated within 30 days")
    assert "old-09" in finding and "old-10" not in finding
    assert summary(out)["resourcesLikelyRetiredStale"] == 15
    assert summary(out)["unprotectedResourcesCount"] == 15


def test_bare_row_list_is_judged_the_same_as_the_envelope():
    rows = [row("srv-a", True), row("srv-b", False, OLD)]
    assert summary(COUNT.transform(rows)) == summary(COUNT.transform(envelope(rows)))


@pytest.mark.parametrize("module,key", [(CRITICAL, "isBackupEnabledForCriticalSystems"), (COUNT, "unprotectedResourcesCount")])
def test_empty_report_is_unevaluated(module, key):
    out = module.transform(envelope([]))
    assert summary(out)[key] is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"


@pytest.mark.parametrize("module,key", [(CRITICAL, "isBackupEnabledForCriticalSystems"), (COUNT, "unprotectedResourcesCount")])
@pytest.mark.parametrize("body", [{"error": "unauthorized"}, {"message": "Forbidden", "code": 403}, None, {}])
def test_error_or_unrecognised_body_is_none(module, key, body):
    out = module.transform(body)
    assert summary(out)[key] is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"


def test_a_future_dated_row_is_not_the_reference():
    # one row stamped in the future must not make every live disabled set look stale
    rows = [row("srv-a", True, "2099-01-01T00:00:00.000Z"), row("srv-b", False, RECENT), row("srv-c", False, RECENT)]
    crit, count = run(rows)
    assert summary(crit)["isBackupEnabledForCriticalSystems"] is False
    assert summary(count)["unprotectedResourcesCount"] == 2
    for out in (crit, count):
        assert summary(out)["resourcesLikelyRetiredStale"] == 0


def test_every_row_future_dated_still_counts_the_disabled_set():
    # no stamp is usable as the reference; the disabled row is counted instead of raising
    crit, count = run([row("srv-a", False, "2099-01-01T00:00:00.000Z")])
    assert summary(crit)["isBackupEnabledForCriticalSystems"] is False
    assert summary(count)["unprotectedResourcesCount"] == 1
