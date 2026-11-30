"""Sophos endpoint checks: one record per hostname, one stale window, notSupported is unreported.

Fixtures are synthetic. Hostnames and ids are made up.
"""
import importlib.util
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest

HERE = Path(__file__).parent
MDR = HERE.parent.parent / "1BC425FA-0638-4BF1-8194-19E7E4F2F43C"
NOW = datetime.utcnow()

# Every copy of the shared helpers, per transform file (transforms run standalone in a sandbox).
SOPHOS = ["isautoupdateenabled", "isencryptionenforced", "iseppconfigured", "ispatchmanagementenabled",
          "isrealtimeprotectionenabled", "staleSensorCount", "istamperprotectionenabled"]
MDR_FILES = ["epp_transform", "isalertingenabled", "isendpointcoveragevalid"]
ALL = [HERE / (n + ".py") for n in SOPHOS] + [MDR / (n + ".py") for n in MDR_FILES]


def load(path):
    spec = importlib.util.spec_from_file_location("m_" + path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def seen(days_ago=0):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def ep(n, host=None, days_ago=0, version="2026.2.1.3.0", volumes=None, kind="computer"):
    e = {
        "id": "e0000000-0000-4000-8000-%012d" % n, "type": kind, "hostname": host or "host-%02d" % n,
        "lastSeenAt": seen(days_ago),
        "assignedProducts": [{"code": "coreAgent", "version": version, "status": "installed"}],
    }
    if volumes is not None:
        e["encryption"] = {"volumes": [{"volumeId": "v%d" % i, "status": s} for i, s in enumerate(volumes)]}
    return e


def body(*items):
    return {"items": list(items), "pages": {"fromKey": None, "nextKey": None, "size": 500, "maxSize": 500}}


def helper_src(path, name):
    s = path.read_text()
    m = re.search(r"^def %s\(.*?(?=^def |\Z)" % name, s, re.S | re.M)
    return m.group(0).replace("parse_time", "parse_seen").strip()


@pytest.mark.parametrize("path", ALL, ids=lambda p: p.stem)
def test_helpers_are_identical_copies_with_one_window(path):
    ref = ALL[0]
    assert helper_src(path, "dedupe_endpoints") == helper_src(ref, "dedupe_endpoints")
    if path.stem != "ispatchmanagementenabled":  # it also returns the newest check-in
        assert helper_src(path, "active_endpoints") == helper_src(ref, "active_endpoints")
    assert load(path).ACTIVE_WINDOW_DAYS == 15


def test_dedupe_keeps_newest_per_hostname_case_insensitive():
    mod = load(HERE / "isautoupdateenabled.py")
    kept, dropped = mod.dedupe_endpoints([
        ep(1, "Srv-A", days_ago=9), ep(2, "srv-a", days_ago=1), ep(3, "SRV-A", days_ago=5),
        ep(4, "srv-b"), {"id": "x", "type": "computer"}, {"id": "y", "type": "computer"}, "junk"])
    assert dropped == 2
    assert sorted(e["id"] for e in kept if e["id"] in ("x", "y")) == ["x", "y"]  # no hostname: kept
    assert {e["hostname"] for e in kept if e.get("hostname")} == {"srv-a", "srv-b"}
    assert [e for e in kept if e.get("hostname", "").lower() == "srv-a"][0]["id"].endswith("002")


def test_old_duplicate_on_old_agent_no_longer_fails_auto_update():
    mod = load(HERE / "isautoupdateenabled.py")
    items = [ep(1, "srv", days_ago=10, version="2025.2.1.0.0"), ep(2, "srv", days_ago=0), ep(3)]
    out = mod.transform(body(*items))
    assert out["transformedResponse"]["isAutoUpdateEnabled"] is True
    assert out["transformedResponse"]["duplicateEndpointsExcluded"] == 1


def test_duplicates_leave_percentage_denominator():
    mod = load(HERE / "iseppconfigured.py")
    good = ep(1, "srv")
    good["assignedProducts"].append({"code": "endpointProtection", "status": "installed"})
    good["health"] = {"overall": "good", "services": {"status": "good"}}
    bad = ep(2, "srv", days_ago=3)
    bad["assignedProducts"] = list(good["assignedProducts"])
    bad["health"] = {"overall": "bad", "services": {"status": "bad"}}
    out = mod.transform(body(good, bad))["transformedResponse"]
    assert out["isEPPConfigured"] == 100 and out["protectedComputers"] == 1
    assert out["duplicateEndpointsExcluded"] == 1


def test_stale_sensor_count_reports_duplicates_not_stale():
    mod = load(HERE / "staleSensorCount.py")
    out = mod.transform(body(ep(1, "srv", days_ago=14), ep(2, "srv"), ep(3)))["transformedResponse"]
    assert out["staleSensorCount"] == 0 and out["duplicateEndpointsExcluded"] == 1


def test_mdr_window_matches_edr_window():
    mod = load(MDR / "isalertingenabled.py")
    out = mod.transform(body(ep(1), ep(2, days_ago=10)))["transformedResponse"]
    assert out["activeEndpoints"] == 2 and out["staleEndpointsExcluded"] == 0
    out = mod.transform(body(ep(1), ep(2, days_ago=20)))["transformedResponse"]
    assert out["activeEndpoints"] == 1 and out["staleEndpointsExcluded"] == 1


def test_epp_transform_reports_duplicates():
    mod = load(MDR / "epp_transform.py")
    out = mod.transform(body(ep(1, "srv", days_ago=2), ep(2, "srv"), ep(3)))
    assert out["additionalInfo"]["transformation"]["inputSummary"]["duplicateEndpointsExcluded"] == 1
    assert out["additionalInfo"]["transformation"]["inputSummary"]["totalEndpoints"] == 2


# --- isEncryptionEnforced -------------------------------------------------------------
ENC = load(HERE / "isencryptionenforced.py")


def enc(*items):
    out = ENC.transform(body(*items))
    return out["transformedResponse"], out["additionalInfo"]["dataCollection"]["status"]


def test_not_supported_is_unreported_not_unencrypted():
    r, status = enc(ep(1, volumes=["encrypted"]), ep(2, volumes=["notSupported"]))
    assert r["isEncryptionEnforced"] is True and r["judgedComputers"] == 1
    assert r["encryptionNotReportedCount"] == 1 and r["encryptedPercentage"] == 100
    assert status == "success"


def test_mixed_volumes_judge_only_supported_ones():
    r, _ = enc(ep(1, volumes=["encrypted", "notSupported"]))
    assert r["isEncryptionEnforced"] is True


def test_real_unencrypted_still_fails():
    r, _ = enc(ep(1, volumes=["encrypted"]), ep(2, volumes=["notEncrypted"]), ep(3, volumes=["notSupported"]))
    assert r["isEncryptionEnforced"] is False and r["encryptedPercentage"] == 50


def test_all_unreported_is_none_and_not_evaluated():
    r, status = enc(ep(1, volumes=["notSupported"]), ep(2))
    assert r["isEncryptionEnforced"] is None and r["encryptionNotReportedCount"] == 2
    assert status == "error"


def test_no_computers_is_none_and_not_evaluated():
    r, status = enc(ep(1, kind="server", volumes=["encrypted"]))
    assert r["isEncryptionEnforced"] is None and status == "error"
