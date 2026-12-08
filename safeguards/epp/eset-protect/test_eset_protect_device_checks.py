"""ESET PROTECT staleSensorCount (GET /v1/devices, ESET Connect): a 15-day window on lastSyncTime, and
None on anything that is not a complete device read. Synthetic devices in ESET's documented shape; no customer data."""
import importlib.util
import os
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = datetime.utcnow()


def load(name):
    spec = importlib.util.spec_from_file_location("eset_protect_" + name, os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def device(i, days_ago=1, enrollment="DEVICE_ENROLLMENT_STATUS_FINISHED"):
    d = {"uuid": "00000000-0000-4000-8000-%012d" % i, "displayName": "host-" + str(i), "lastSyncTime": iso(days_ago),
         "deviceType": "DEVICE_TYPE_DESKTOP"}
    if enrollment is not None:
        d["enrollmentStatus"] = enrollment
    return d


def body(devices, next_token=""):
    return {"devices": devices, "nextPageToken": next_token}


def run(key, payload):
    return load(key)(payload)


def value(key, payload, field="staleSensorCount"):
    return run(key, payload)["transformedResponse"][field]


def not_evaluated(key, payload):
    out = run(key, payload)
    return out["additionalInfo"]["dataCollection"]["status"] == "error" and None in out["transformedResponse"].values()


FLEET = [device(1), device(2), device(3, days_ago=10), device(4, days_ago=40)]


def test_stale_device_is_counted():
    assert value("stalesensorcount", body(FLEET)) == 1


def test_pending_and_failed_enrollment_are_not_counted():
    fleet = FLEET + [device(5, days_ago=60, enrollment="DEVICE_ENROLLMENT_STATUS_PENDING"),
                     device(6, days_ago=60, enrollment="DEVICE_ENROLLMENT_STATUS_FAILED")]
    assert value("stalesensorcount", body(fleet)) == 1


def test_absent_enrollment_status_is_counted():
    assert value("stalesensorcount", body(FLEET + [device(7, days_ago=60, enrollment=None)])) == 2


def test_truncated_read_is_not_evaluated():
    assert not_evaluated("stalesensorcount", body(FLEET, next_token="abc"))


def test_integration_service_truncation_marker_is_not_evaluated():
    fresh = [device(1), device(2), device(3)]
    assert not_evaluated("stalesensorcount", dict(body(fresh), paginationTruncated=True))
    assert not_evaluated("stalesensorcount", {"response": body(fresh), "paginationTruncated": True})
    assert not_evaluated("stalesensorcount", {"response": dict(body(fresh), truncated=True)})
    stats = {"paginationStats": {"devices": {"paginationTruncated": True}}}
    assert not_evaluated("stalesensorcount", dict(body(fresh), **stats))
    assert not_evaluated("stalesensorcount", {"validation": {"status": "valid"}, "data": body(fresh),
                                              "paginationTruncated": True})
    assert value("stalesensorcount", dict(body(fresh), paginationTruncated=False)) == 0


def test_sync_stamp_with_non_utc_offset_is_unreadable():
    offset = dict(device(2), lastSyncTime=iso(1)[:19] + "+05:00")
    assert value("stalesensorcount", body([device(1), offset])) == 1
    utc = dict(device(2), lastSyncTime=iso(1)[:19] + "+00:00")
    assert value("stalesensorcount", body([device(1), utc])) == 0


def test_no_device_list_is_not_evaluated():
    for payload in [{}, {"devices": None}, {"error": {"message": "Unauthorized"}}, "", None]:
        assert not_evaluated("stalesensorcount", payload)


def test_empty_fleet_is_not_evaluated():
    assert not_evaluated("stalesensorcount", body([]))


def test_dark_fleet_is_all_stale():
    assert value("stalesensorcount", body([device(1, days_ago=30), device(2, days_ago=31)])) == 2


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
    assert value("stalesensorcount", enriched) == 1
    assert value("stalesensorcount", json.dumps(body(FLEET))) == 1
    assert value("stalesensorcount", {"apiResponse": body(FLEET)}) == 1


def test_future_dated_sync_does_not_anchor_the_window():
    future = device(19, days_ago=-400)
    assert not_evaluated("stalesensorcount", body([future]))
    assert value("stalesensorcount", body([future] + [device(20 + i, days_ago=2) for i in range(5)])) == 1
