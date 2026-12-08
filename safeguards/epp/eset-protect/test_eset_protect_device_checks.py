"""ESET PROTECT device checks (GET /v1/devices, ESET Connect): protection judged from ESET's own
functionalityStatus, a 15-day window on lastSyncTime, stale counted on its own, and None on anything
that is not a complete device read. Synthetic devices in ESET's documented shape; no customer data."""
import importlib.util
import os
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = datetime.utcnow()
OK = "DEVICE_FUNCTIONALITY_STATUS_OK"
RECOMMENDED = "DEVICE_FUNCTIONALITY_STATUS_ATTENTION_RECOMMENDED"
REQUIRED = "DEVICE_FUNCTIONALITY_STATUS_ATTENTION_REQUIRED"


def load(name):
    spec = importlib.util.spec_from_file_location("eset_protect_" + name, os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def device(i, status=OK, days_ago=1, enrollment="DEVICE_ENROLLMENT_STATUS_FINISHED", muted=None):
    d = {"uuid": "00000000-0000-4000-8000-%012d" % i, "displayName": "host-" + str(i), "lastSyncTime": iso(days_ago),
         "deviceType": "DEVICE_TYPE_DESKTOP", "activeProducts": [{"name": "x"}]}
    if status is not None:
        d["functionalityStatus"] = status
    if enrollment is not None:
        d["enrollmentStatus"] = enrollment
    if muted is not None:
        d["isMuted"] = muted
    return d


def body(devices, next_token=""):
    return {"devices": devices, "nextPageToken": next_token}


def run(key, payload):
    return load(key)(payload)


def value(key, payload, field=None):
    return run(key, payload)["transformedResponse"][field or ("isEPPEnabled" if key == "iseppenabled" else "staleSensorCount")]


def not_evaluated(key, payload):
    out = run(key, payload)
    return out["additionalInfo"]["dataCollection"]["status"] == "error" and None in out["transformedResponse"].values()


FLEET = [device(1), device(2, status=RECOMMENDED), device(3, days_ago=10), device(4, days_ago=40)]


def test_healthy_fleet_passes_and_stale_device_is_not_judged():
    out = run("iseppenabled", body(FLEET))["transformedResponse"]
    assert out["isEPPEnabled"] is True
    assert out["judgedDevices"] == 3
    assert out["staleSensorCount"] == 1


def test_attention_required_device_fails_and_is_named():
    full = run("iseppenabled", body(FLEET + [device(5, status=REQUIRED)]))
    assert full["transformedResponse"]["isEPPEnabled"] is False
    assert "host-5" in full["additionalInfo"]["evaluation"]["failReasons"][0]


def test_muted_device_is_still_judged():
    assert value("iseppenabled", body(FLEET + [device(6, status=REQUIRED, muted=True)])) is False


def test_stale_attention_required_device_is_not_judged():
    assert value("iseppenabled", body(FLEET + [device(7, status=REQUIRED, days_ago=60)])) is True


def test_pending_enrollment_is_not_judged():
    assert value("iseppenabled", body(FLEET + [device(8, status=REQUIRED, enrollment="DEVICE_ENROLLMENT_STATUS_PENDING")])) is True


def test_absent_enrollment_status_is_judged():
    assert value("iseppenabled", body([device(9, status=REQUIRED, enrollment=None)])) is False


def test_missing_status_is_unreadable_not_ok():
    assert not_evaluated("iseppenabled", body([device(1), device(10, status=None)]))
    assert not_evaluated("iseppenabled", body([device(1), device(11, status="DEVICE_FUNCTIONALITY_STATUS_UNSPECIFIED")]))


def test_attention_required_wins_over_unreadable():
    assert value("iseppenabled", body([device(10, status=None), device(12, status=REQUIRED)])) is False


def test_truncated_read_is_not_evaluated():
    assert not_evaluated("iseppenabled", body(FLEET, next_token="abc"))
    assert not_evaluated("stalesensorcount", body(FLEET, next_token="abc"))


def test_no_device_list_is_not_evaluated():
    for payload in [{}, {"devices": None}, {"error": {"message": "Unauthorized"}}, "", None]:
        assert not_evaluated("iseppenabled", payload)
        assert not_evaluated("stalesensorcount", payload)


def test_empty_fleet_is_not_evaluated():
    assert not_evaluated("iseppenabled", body([]))
    assert not_evaluated("stalesensorcount", body([]))


def test_dark_fleet_is_not_evaluated_and_all_stale():
    dark = [device(1, days_ago=30), device(2, days_ago=31)]
    assert not_evaluated("iseppenabled", body(dark))
    assert value("stalesensorcount", body(dark)) == 2


def test_stale_count_includes_never_synced_device():
    never = device(13)
    del never["lastSyncTime"]
    assert value("stalesensorcount", body(FLEET + [never])) == 2


def test_stale_count_zero_case_and_unreadable_times():
    assert value("stalesensorcount", body([device(1), device(2)])) == 0
    no_times = [device(1), device(2)]
    for d in no_times:
        del d["lastSyncTime"]
    assert not_evaluated("stalesensorcount", body(no_times))


def test_enriched_and_string_input_shapes():
    import json
    enriched = {"data": body(FLEET), "validation": {"status": "skipped", "errors": [], "warnings": []}}
    assert value("iseppenabled", enriched) is True
    assert value("stalesensorcount", json.dumps(body(FLEET))) == 1
    assert value("iseppenabled", {"apiResponse": body(FLEET)}) is True


def test_ok_device_without_an_active_product_is_not_evaluated():
    bare = device(14)
    del bare["activeProducts"]
    assert not_evaluated("iseppenabled", body([device(1), bare]))
    empty = device(15)
    empty["activeProducts"] = []
    assert not_evaluated("iseppenabled", body([device(1), empty]))
    assert value("iseppenabled", body([device(1), empty, device(16, status=REQUIRED)])) is False


def test_mobile_device_without_a_product_is_counted_not_judged():
    phone = device(17)
    del phone["activeProducts"]
    phone["isMobile"] = True
    tablet = device(18)
    del tablet["activeProducts"]
    tablet["deviceType"] = "DEVICE_TYPE_TABLET"
    out = run("iseppenabled", body([device(1), phone, tablet]))
    assert out["transformedResponse"]["isEPPEnabled"] is True
    assert out["transformedResponse"]["judgedDevices"] == 1


def test_mobile_device_without_a_product_reporting_a_critical_issue_still_fails():
    phone = device(19, status=REQUIRED)
    del phone["activeProducts"]
    phone["isMobile"] = True
    out = run("iseppenabled", body([device(1), phone]))
    assert out["transformedResponse"]["isEPPEnabled"] is False
    assert out["transformedResponse"]["judgedDevices"] == 2


def test_fleet_of_only_product_less_mobiles_is_not_evaluated():
    phone = device(20)
    del phone["activeProducts"]
    phone["isMobile"] = True
    assert not_evaluated("iseppenabled", body([phone]))


def test_future_dated_sync_does_not_anchor_the_window():
    future = device(19, days_ago=-400)
    fleet = [future] + [device(20 + i, status=REQUIRED) for i in range(5)]
    assert not_evaluated("iseppenabled", body([future]))
    assert value("iseppenabled", body(fleet)) is False
    assert value("iseppenabled", body(fleet), "judgedDevices") == 5
    assert value("stalesensorcount", body(fleet)) == 1
