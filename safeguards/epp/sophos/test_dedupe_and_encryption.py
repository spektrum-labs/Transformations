"""Sophos endpoint checks: re-imaged records merge on hostname plus a shared MAC, one stale window,
notSupported is not encrypted.

Fixtures are synthetic. Hostnames and ids are made up.
"""
import importlib.util
import re
from datetime import datetime, timedelta
from pathlib import Path

import copy

import pytest

HERE = Path(__file__).parent
MDR = HERE.parent.parent / "1BC425FA-0638-4BF1-8194-19E7E4F2F43C"
NOW = datetime.utcnow()

# Every copy of the shared helpers, per transform file (transforms run standalone in a sandbox).
SOPHOS = ["isautoupdateenabled", "isencryptionenforced", "iseppconfigured", "ispatchmanagementenabled",
          "isrealtimeprotectionenabled", "staleSensorCount", "istamperprotectionenabled"]
MDR_FILES = ["epp_transform", "isalertingenabled", "isendpointcoveragevalid", "isdiskencryptionenabled"]
ALL = [HERE / (n + ".py") for n in SOPHOS] + [MDR / (n + ".py") for n in MDR_FILES]


def load(path):
    spec = importlib.util.spec_from_file_location("m_" + path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def seen(days_ago=0):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def mac(n):
    return "00:1B:63:00:%02X:%02X" % (n // 256, n % 256)


def ep(n, host=None, days_ago=0, version="2026.2.1.3.0", volumes=None, kind="computer", macs=None):
    """A synthetic endpoint. Records with the same `macs` share a MAC (one machine); default is its own MAC."""
    e = {
        "id": "e0000000-0000-4000-8000-%012d" % n, "type": kind, "hostname": host or "host-%02d" % n,
        "lastSeenAt": seen(days_ago), "macAddresses": [mac(n)] if macs is None else list(macs),
        "assignedProducts": [{"code": "coreAgent", "version": version, "status": "installed"}],
    }
    if volumes is not None:
        e["encryption"] = {"volumes": [{"volumeId": "v%d" % i, "status": s} for i, s in enumerate(volumes)]}
    return e


def body(*items):
    return {"items": list(items), "pages": {"fromKey": None, "nextKey": None, "size": 500, "maxSize": 500}}


def helper_src(path, name):
    s = path.read_text()
    pattern = r"^%s = .*$" if name.isupper() else r"^def %s\b.*?(?=^def |^[A-Z_]+ = |\Z)"
    m = re.search(pattern % name, s, re.S | re.M) if not name.isupper() else re.search(pattern % name, s, re.M)
    return m.group(0).strip()


@pytest.mark.parametrize("path", ALL, ids=lambda p: p.stem)
def test_helpers_are_identical_copies_with_one_window(path):
    for name in ("parse_seen", "GENERIC_HOSTNAMES", "mac_addresses", "dedupe_endpoints", "active_endpoints"):
        assert helper_src(path, name) == helper_src(ALL[0], name), name
    assert load(path).ACTIVE_WINDOW_DAYS == 32


@pytest.mark.parametrize("path", ALL, ids=lambda p: p.stem)
def test_dedupe_runs_before_stale_filter(path):
    src = path.read_text()
    assert "= dedupe_endpoints(" in src and "= active_endpoints(" in src
    assert src.index("= dedupe_endpoints(") < src.index("= active_endpoints(")


def find_count(out, key):
    """The count lives in the result, or in the input summary for epp_transform."""
    tr = out["transformedResponse"]
    if isinstance(tr, dict) and key in tr:
        return tr[key]
    return out["additionalInfo"]["transformation"]["inputSummary"][key]


@pytest.mark.parametrize("path", ALL, ids=lambda p: p.stem)
def test_every_check_dedupes_and_reports_the_count(path):
    out = load(path).transform(body(ep(1, "Srv", days_ago=3, macs=[mac(900)]), ep(2, "srv", macs=[mac(900)]), ep(3)))
    assert find_count(out, "duplicateEndpointsExcluded") == 1


DARK = [p for p in ALL if p.stem != "staleSensorCount"]  # for it the stale count is the evidence


@pytest.mark.parametrize("path", DARK, ids=lambda p: p.stem)
def test_dark_fleet_is_not_evaluated(path):
    out = load(path).transform(body(ep(1, days_ago=200), ep(2, days_ago=201)))
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"
    tr = out["transformedResponse"]
    assert isinstance(tr, dict) and all(v is None for k, v in tr.items() if k.startswith("is") and not isinstance(v, (dict, list)))
    assert any(v is None for v in tr.values())


def test_dedupe_keeps_newest_per_hostname_case_insensitive():
    mod = load(HERE / "isautoupdateenabled.py")
    kept, dropped, _ = mod.dedupe_endpoints([
        ep(1, "Srv-A", days_ago=9, macs=[mac(900)]), ep(2, "srv-a", days_ago=1, macs=[mac(900)]), ep(3, "SRV-A", days_ago=5, macs=[mac(900)]), ep(4, "srv-b")])
    assert dropped == 2
    assert sorted(e["id"][-3:] for e in kept) == ["002", "004"]


def test_dedupe_never_merges_when_a_timestamp_is_missing_or_unreadable():
    mod = load(HERE / "isautoupdateenabled.py")
    for bad in (None, "", "garbage"):
        broken = ep(2, "srv", macs=[mac(900)])
        broken["lastSeenAt"] = bad
        kept, dropped, _ = mod.dedupe_endpoints([ep(1, "srv", days_ago=2, macs=[mac(900)]), broken, ep(3, "srv", days_ago=1, macs=[mac(900)])])
        assert dropped == 0 and len(kept) == 3
    gone = ep(2, "srv", macs=[mac(900)])
    del gone["lastSeenAt"]
    assert mod.dedupe_endpoints([ep(1, "srv", macs=[mac(900)]), gone])[1] == 0


def test_dedupe_tie_is_decided_by_id_not_order():
    mod = load(HERE / "isautoupdateenabled.py")
    a, b = ep(1, "srv", macs=[mac(900)]), ep(2, "srv", macs=[mac(900)])
    b["lastSeenAt"] = a["lastSeenAt"]
    for order in ([a, b], [b, a]):
        kept, dropped, _ = mod.dedupe_endpoints(order)
        assert dropped == 1 and kept[0]["id"] == b["id"]


def test_dedupe_skips_generic_and_missing_hostnames():
    mod = load(HERE / "isautoupdateenabled.py")
    items = [ep(i, h, days_ago=i, macs=[mac(900)]) for i, h in enumerate(["localhost", "LocalHost", "unknown", "Unknown", "default", "DEFAULT", "", "  "])]
    nameless = ep(20, macs=[mac(900)])
    del nameless["hostname"]
    kept, dropped, _ = mod.dedupe_endpoints(items + [nameless, dict(nameless, id="other")])
    assert dropped == 0 and len(kept) == len(items) + 2


def test_dedupe_keys_on_hostname_and_type():
    mod = load(HERE / "isautoupdateenabled.py")
    kept, dropped, _ = mod.dedupe_endpoints([ep(1, "srv", kind="computer", macs=[mac(900)]), ep(2, "srv", kind="server", macs=[mac(900)])])
    assert dropped == 0 and len(kept) == 2


def test_old_duplicate_on_old_agent_no_longer_fails_auto_update():
    mod = load(HERE / "isautoupdateenabled.py")
    items = [ep(1, "srv", days_ago=10, version="2025.2.1.0.0", macs=[mac(900)]), ep(2, "srv", days_ago=0, macs=[mac(900)]), ep(3)]
    out = mod.transform(body(*items))
    assert out["transformedResponse"]["isAutoUpdateEnabled"] is True
    assert out["transformedResponse"]["duplicateEndpointsExcluded"] == 1


def test_duplicates_leave_percentage_denominator():
    mod = load(HERE / "iseppconfigured.py")
    good = ep(1, "srv", macs=[mac(900)])
    good["assignedProducts"].append({"code": "endpointProtection", "status": "installed"})
    good["health"] = {"overall": "good", "services": {"status": "good"}}
    bad = ep(2, "srv", days_ago=3, macs=[mac(900)])
    bad["assignedProducts"] = list(good["assignedProducts"])
    bad["health"] = {"overall": "bad", "services": {"status": "bad"}}
    out = mod.transform(body(good, bad))["transformedResponse"]
    assert out["isEPPConfigured"] == 100 and out["protectedComputers"] == 1


def test_stale_sensor_count_reports_duplicates_not_stale():
    mod = load(HERE / "staleSensorCount.py")
    out = mod.transform(body(ep(1, "srv", days_ago=14, macs=[mac(900)]), ep(2, "srv", macs=[mac(900)]), ep(3)))["transformedResponse"]
    assert out["staleSensorCount"] == 0 and out["duplicateEndpointsExcluded"] == 1


def test_mdr_window_matches_edr_window():
    mod = load(MDR / "isalertingenabled.py")
    out = mod.transform(body(ep(1), ep(2, days_ago=31)))["transformedResponse"]
    assert out["activeEndpoints"] == 2 and out["staleEndpointsExcluded"] == 0
    out = mod.transform(body(ep(1), ep(2, days_ago=33)))["transformedResponse"]
    assert out["activeEndpoints"] == 1 and out["staleEndpointsExcluded"] == 1


def test_stale_window_sits_past_sophos_removal_minimum():
    # Sophos Central's inactive-device removal can be set no lower than 31 days for MSP tenants and runs
    # nightly, so an endpoint not seen for 16 to 31 days is one that removal has not yet had the chance to
    # clear. It must not count as stale; one past 32 days must.
    mod = load(HERE / "staleSensorCount.py")
    out = mod.transform(body(ep(1), ep(2, days_ago=16), ep(3, days_ago=31)))["transformedResponse"]
    assert out["staleSensorCount"] == 0 and out["activeWindowDays"] == 32
    out = mod.transform(body(ep(1), ep(2, days_ago=31), ep(3, days_ago=33)))["transformedResponse"]
    assert out["staleSensorCount"] == 1 and out["activeEndpoints"] == 2


# --- isEncryptionEnforced / isDiskEncryptionEnabled (same rule) --------------------------
ENC_FILES = [(HERE / "isencryptionenforced.py", "isEncryptionEnforced"), (MDR / "isdiskencryptionenabled.py", "isDiskEncryptionEnabled")]


@pytest.fixture(params=ENC_FILES, ids=lambda p: p[1])
def enc(request):
    path, key = request.param
    mod = load(path)

    def run(*items):
        out = mod.transform(body(*items))
        return out["transformedResponse"], out["additionalInfo"]["dataCollection"]["status"], key
    return run


def test_every_computer_encrypted_passes(enc):
    r, status, key = enc(ep(1, volumes=["encrypted"]), ep(2, volumes=["encrypted", "encrypted"]))
    assert r[key] is True and status == "success" and r["encryptedPercentage"] == 100


def test_not_supported_volume_beside_an_encrypted_one_is_not_encrypted(enc):
    """No Sophos volume flag marks a volume removable or recovery, so notSupported is not set aside."""
    r, status, key = enc(ep(1, volumes=["encrypted"]), ep(2, volumes=["encrypted", "notSupported"]))
    assert r[key] is False and status == "success" and r["encryptedPercentage"] == 50


def test_one_encrypted_among_unreported_is_not_a_pass(enc):
    r, status, key = enc(ep(1, volumes=["encrypted"]), *[ep(n) for n in range(2, 12)])
    assert r[key] is None and status == "error"
    assert r["encryptionNotReportedCount"] == 10 and r["encryptedPercentage"] == 9


def test_not_supported_only_is_not_encrypted(enc):
    r, status, key = enc(ep(1, volumes=["encrypted"]), ep(2, volumes=["notSupported"]))
    assert r[key] is False and status == "success"
    assert r["encryptionNotReportedCount"] == 0 and r["judgedComputers"] == 2


def test_any_unencrypted_computer_fails_even_with_unreported(enc):
    r, status, key = enc(ep(1, volumes=["encrypted"]), ep(2, volumes=["notEncrypted"]), ep(3))
    assert r[key] is False and status == "success" and r["encryptedPercentage"] == 33


def test_all_unreported_is_none_and_not_evaluated(enc):
    r, status, key = enc(ep(1, volumes=[]), ep(2))
    assert r[key] is None and r["encryptionNotReportedCount"] == 2 and status == "error"


def test_no_computers_is_none_and_not_evaluated(enc):
    r, status, key = enc(ep(1, kind="server", volumes=["encrypted"]))
    assert r[key] is None and status == "error"


def test_dropped_hostnames_are_listed_for_the_reviewer():
    mod = load(HERE / "isautoupdateenabled.py")
    kept, dropped, hosts = mod.dedupe_endpoints([ep(1, "Srv-A", days_ago=9, macs=[mac(900)]), ep(2, "srv-a", macs=[mac(900)]), ep(3, "srv-b")])
    assert dropped == 1 and hosts == ["Srv-A"]
    many = [ep(i, "h%02d" % (i // 2), days_ago=i % 2 + 1, macs=[mac(i // 2)]) for i in range(60)]
    assert len(mod.dedupe_endpoints(many)[2]) == 20


@pytest.mark.parametrize("path", ALL, ids=lambda p: p.stem)
def test_every_check_reports_dropped_hostnames(path):
    out = load(path).transform(body(ep(1, "Srv", days_ago=3, macs=[mac(900)]), ep(2, "srv", macs=[mac(900)]), ep(3)))
    assert find_count(out, "duplicateHostnamesExcluded") == ["Srv"]


# --- same hostname is not enough: two live machines are both counted ----------------------
def full(n, macs, hours_ago=0):
    """A live, fully healthy, encrypted, MDR-managed computer named MacBook-Pro."""
    e = ep(n, "MacBook-Pro", volumes=["encrypted"], macs=macs)
    e["lastSeenAt"] = (NOW - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    e["lastOsUpdateAt"] = e["lastSeenAt"]
    e["tamperProtectionEnabled"] = True
    e["tamperProtectionSupported"] = True
    e["mdrManaged"] = True
    e["os"] = {"platform": "macOS", "isServer": False}
    e["health"] = {"overall": "good", "threats": {"status": "good"},
                   "services": {"status": "good", "serviceDetails": [{"name": "Sophos File Scanner", "status": "running"}]}}
    e["assignedProducts"] = [{"code": c, "version": "2026.2.1.3.0", "status": "installed"}
                             for c in ("coreAgent", "endpointProtection", "interceptX", "mdrManaged")]
    return e


def set_path(e, path, value):
    for key in path[:-1]:
        e = e[key]
    e[path[-1]] = value


AGENT_OLD = [{"code": c, "version": "2024.1.0.0.0", "status": "installed"} for c in ("coreAgent", "endpointProtection", "interceptX", "mdrManaged")]
NO_MDR = (("mdrManaged",), False)
# (file, criteria key, how the second machine is bad, verdict with both machines counted)
TWINS = [
    (HERE / "isencryptionenforced.py", "isEncryptionEnforced", (("encryption", "volumes"), [{"volumeId": "v0", "status": "notEncrypted"}]), False),
    (MDR / "isdiskencryptionenabled.py", "isDiskEncryptionEnabled", (("encryption", "volumes"), [{"volumeId": "v0", "status": "notEncrypted"}]), False),
    (HERE / "istamperprotectionenabled.py", "isTamperProtectionEnabled", (("tamperProtectionEnabled",), False), False),
    (HERE / "isrealtimeprotectionenabled.py", "isRealTimeProtectionEnabled", (("health", "services", "serviceDetails"), [{"name": "Sophos File Scanner", "status": "stopped"}]), False),
    (HERE / "isautoupdateenabled.py", "isAutoUpdateEnabled", (("assignedProducts",), AGENT_OLD), False),
    (HERE / "ispatchmanagementenabled.py", "isPatchManagementEnabled", (("lastOsUpdateAt",), seen(200)), False),
    (HERE / "iseppconfigured.py", "isEPPConfigured", (("health", "overall"), "bad"), 50),
    (MDR / "isalertingenabled.py", "isAlertingEnabled", NO_MDR, False),
    (MDR / "isendpointcoveragevalid.py", "isEndpointCoverageValid", NO_MDR, False),
    (MDR / "epp_transform.py", "MDR", NO_MDR, 50),
]


@pytest.mark.parametrize("path,key,bad,verdict", TWINS, ids=lambda v: v.stem if isinstance(v, Path) else None)
def test_two_live_machines_sharing_a_hostname_are_both_judged(path, key, bad, verdict):
    mod = load(path)
    good = full(1, [mac(1)])
    other = full(2, [mac(2)], hours_ago=1)
    set_path(other, *bad)
    out = mod.transform(body(good, other))
    assert out["transformedResponse"][key] == verdict
    assert find_count(out, "duplicateEndpointsExcluded") == 0
    # The same bad record with the good one's MAC is a re-image of it: it merges away.
    reimaged = copy.deepcopy(other)
    reimaged["macAddresses"] = [mac(1).lower().replace(":", "-"), mac(77)]
    out = mod.transform(body(good, reimaged))
    assert find_count(out, "duplicateEndpointsExcluded") == 1
    assert out["transformedResponse"][key] == mod.transform(body(good))["transformedResponse"][key]


def test_dedupe_needs_a_shared_hardware_mac():
    mod = load(HERE / "isautoupdateenabled.py")
    one = ep(1, "srv", days_ago=2, macs=["00:1b:63:00:00:01", "02:42:ac:11:00:02"])
    # A shared locally administered (virtual adapter) MAC, an all-zero MAC, junk or no MAC list never merge.
    for other in (["02:42:ac:11:00:02"], ["00:00:00:00:00:00"], ["n/a"], [], None):
        two = ep(2, "srv", macs=other or [])
        if other is None:
            del two["macAddresses"]
        assert mod.dedupe_endpoints([one, two])[1] == 0, other
    # Any shared hardware MAC merges, whatever the separator or case.
    assert mod.dedupe_endpoints([one, ep(2, "SRV", macs=["001B.6300.0001"])])[1] == 1
    assert mod.dedupe_endpoints([one, ep(2, "srv", macs=["00-1B-63-00-00-01"])])[1] == 1


def test_dedupe_chains_records_through_shared_macs():
    mod = load(HERE / "isautoupdateenabled.py")
    a = ep(1, "srv", days_ago=9, macs=[mac(1)])
    b = ep(2, "srv", days_ago=1, macs=[mac(2)])
    c = ep(3, "srv", days_ago=5, macs=[mac(1), mac(2)])
    kept, dropped, _ = mod.dedupe_endpoints([a, b, c])
    assert dropped == 2 and [e["id"] for e in kept] == [b["id"]]


def test_stale_record_of_another_machine_with_the_same_hostname_stays_stale():
    mod = load(HERE / "staleSensorCount.py")
    old = ep(1, "srv", days_ago=60, macs=[mac(1)])
    live = ep(2, "srv", macs=[mac(2)])
    out = mod.transform(body(old, live, ep(3)))["transformedResponse"]
    assert out["staleSensorCount"] == 1 and out["duplicateEndpointsExcluded"] == 0
    # A true re-image (same hostname and a shared MAC) folds the old record into the live one.
    old["macAddresses"] = [mac(2)]
    out = mod.transform(body(old, live, ep(3)))["transformedResponse"]
    assert out["staleSensorCount"] == 0 and out["duplicateEndpointsExcluded"] == 1
