"""NinjaOne audit fixes: OS-version visibility on device records, no-evidence patch checks are not evaluated,
encryption does not pass on a minority of evaluable volumes, scanFailureCount windows and resolves failures
(synthetic data)."""
import importlib.util
import pathlib
import time

HERE = pathlib.Path(__file__).resolve().parent
DAY = 86400
NOW = time.time()


def run(key, body):
    spec = importlib.util.spec_from_file_location("n1a_" + key, HERE / (key + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform(body)


def out(key, body):
    return run(key, body)["transformedResponse"]


def not_evaluated(key, body):
    r = run(key, body)
    return r["transformedResponse"][key] is None and r["additionalInfo"]["dataCollection"]["status"] == "error"


class TestOSVersionVisible:
    key = "isDeviceOSVersionVisible"

    def dev(self, i, nc, os_name):
        d = {"id": i, "systemName": "h%d" % i, "nodeClass": nc}
        if os_name is not None:
            d["os"] = {"name": os_name}
        return d

    def test_device_records_pass_and_mdm_nodes_excluded(self):
        body = [self.dev(1, "WINDOWS_WORKSTATION", "Windows 11"), self.dev(2, "MAC", "macOS 14"),
                self.dev(3, "LINUX_SERVER", "Ubuntu"), self.dev(4, "APPLE_IOS", None), self.dev(5, "ANDROID", None)]
        o = out(self.key, body)
        assert o[self.key] is True
        assert o["totalDevicesReported"] == 3

    def test_agent_device_without_os_name_fails(self):
        body = [self.dev(1, "WINDOWS_SERVER", "Windows"), self.dev(2, "MAC_SERVER", None)]
        o = out(self.key, body)
        assert o[self.key] is False and o["devicesWithOSVersionVisible"] == 1

    def test_zero_agent_records_not_evaluated(self):
        assert not_evaluated(self.key, [])
        assert not_evaluated(self.key, [self.dev(1, "APPLE_IOS", None), self.dev(2, "ANDROID", None)])
        assert not_evaluated(self.key, {"unknown": 1})

    def test_missing_node_class_with_os_counts_and_exclusions_counted(self):
        body = [{"id": 1, "os": {"name": "Windows"}}, {"id": 2, "os": {}}, self.dev(3, "VMWARE_VM_GUEST", None)]
        r = run(self.key, body)
        assert r["transformedResponse"]["totalDevicesReported"] == 2
        assert r["transformedResponse"][self.key] is False
        assert r["additionalInfo"]["transformation"]["inputSummary"]["nonAgentDevicesExcluded"] == 1

    def test_devices_wrapper_is_read(self):
        o = out(self.key, {"devices": [self.dev(1, "WINDOWS_WORKSTATION", "Windows 11"), self.dev(2, "APPLE_IOS", None)]})
        assert o[self.key] is True and o["totalDevicesReported"] == 1

    def test_operating_systems_query_shape_still_works(self):
        assert out(self.key, {"results": [{"deviceId": 1, "name": "Windows 11"}]})[self.key] is True
        assert out(self.key, {"results": [{"deviceId": 1, "name": ""}]})[self.key] is False


class TestPatchNoEvidence:
    POLICIES = [{"id": 1, "name": "P", "nodeClass": "WINDOWS_WORKSTATION", "enabled": [], "conditions": [],
                 "parentPolicyId": []}]

    def test_os_patch_no_evidence_is_not_evaluated(self):
        assert not_evaluated("isPatchManagementEnabled", {"policies": self.POLICIES})

    def test_os_patch_recent_install_still_passes(self):
        body = {"policies": self.POLICIES, "devices": [{"id": 7, "nodeClass": "WINDOWS_WORKSTATION", "policyId": 1}],
                "osPatchInstalls": [{"deviceId": 7, "status": "INSTALLED", "installedAt": NOW - DAY}]}
        assert out("isPatchManagementEnabled", body)["isPatchManagementEnabled"] is True

    def test_os_patch_explicit_disabled_is_false(self):
        p = [dict(self.POLICIES[0], patchManagement={"enabled": False})]
        assert out("isPatchManagementEnabled", {"policies": p})["isPatchManagementEnabled"] is False

    def test_third_party_no_evidence_is_not_evaluated(self):
        assert not_evaluated("isThirdPartyPatchManagementEnabled", {"policies": self.POLICIES})

    def test_third_party_explicit_signals(self):
        k = "isThirdPartyPatchManagementEnabled"
        on = [dict(self.POLICIES[0], conditions=[{"type": "SOFTWARE_PATCH_MANAGEMENT", "enabled": True}])]
        off = [dict(self.POLICIES[0], conditions=[{"type": "SOFTWARE_PATCH_MANAGEMENT", "enabled": False}])]
        assert out(k, {"policies": on})[k] is True
        assert out(k, {"policies": off})[k] is False


    def test_stale_readable_history_is_false(self):
        body = {"policies": self.POLICIES, "devices": [{"id": 7, "nodeClass": "WINDOWS_WORKSTATION", "policyId": 1}],
                "osPatchInstalls": [{"deviceId": 7, "status": "INSTALLED", "installedAt": NOW - 90 * DAY}]}
        assert out("isPatchManagementEnabled", body)["isPatchManagementEnabled"] is False


class TestEncryption:
    key = "isEncryptionEnabled"

    def win(self, i, enc):
        return {"deviceId": i, "driveLetter": "C:",
                "bitLockerStatus": {"conversionStatus": "FULLY_ENCRYPTED" if enc else "DECRYPTED"}}

    def mac(self, i):
        return {"deviceId": i, "name": "/"}

    def test_minority_evaluated_is_not_evaluated_and_keeps_counts(self):
        body = [self.win(1, True), self.win(2, True)] + [self.mac(i) for i in range(10, 30)]
        r = run(self.key, body)
        assert r["transformedResponse"][self.key] is None
        assert r["additionalInfo"]["dataCollection"]["status"] == "error"
        assert r["transformedResponse"]["unevaluableSystemVolumes"] == 20
        assert r["transformedResponse"]["totalSystemVolumes"] == 2

    def test_unencrypted_evaluated_volume_is_false(self):
        body = [self.win(1, True), self.win(2, False)] + [self.mac(i) for i in range(10, 30)]
        assert out(self.key, body)[self.key] is False

    def test_any_unevaluable_with_all_encrypted_is_not_evaluated(self):
        body = [self.win(i, True) for i in range(5)] + [self.mac(10)]
        assert not_evaluated(self.key, body)

    def test_all_windows_encrypted_passes(self):
        assert out(self.key, [self.win(i, True) for i in range(5)])[self.key] is True

    def test_unevaluable_equals_total_and_total_zero(self):
        assert not_evaluated(self.key, [self.win(1, True), self.mac(2)])
        r = run(self.key, [self.mac(2), self.mac(3)])
        assert r["transformedResponse"][self.key] is None
        assert r["transformedResponse"]["unevaluableSystemVolumes"] == 2
        assert out(self.key, [])[self.key] is False

    def test_unreadable_mac_or_linux_volume_is_never_counted_encrypted(self):
        # NinjaOne's volume record has no FileVault/LUKS state; a lookalike field is not a reading.
        for vol in ({"deviceId": 9, "name": "/", "encrypted": True, "fileVaultStatus": "ON"},
                    {"deviceId": 9, "name": "/", "bitLockerStatus": {"conversionStatus": "FULLY_ENCRYPTED"}}):
            assert not_evaluated(self.key, [self.win(1, True), vol])

    def test_truncated_cursor_with_unevaluable_is_false(self):
        body = {"cursor": {"count": 99}, "results": [self.win(1, True), self.mac(2)]}
        assert out(self.key, body)[self.key] is False


class TestScanFailureCount:
    key = "scanFailureCount"

    def rec(self, dev, kb, status, days_ago, field="installedAt", **extra):
        r = {"deviceId": dev, "kbNumber": kb, "status": status, field: NOW - days_ago * DAY}
        r.update(extra)
        return r

    def test_window_and_later_install(self):
        rows = [self.rec(1, "KB1", "FAILED", 5),                        # counts
                self.rec(2, "KB1", "FAILED", 45),                       # inside the 60-day window, never installed: counts
                self.rec(3, "KB1", "FAILED", 10), self.rec(3, "KB1", "INSTALLED", 2),   # resolved
                self.rec(4, "KB1", "FAILED", 2), self.rec(4, "KB1", "INSTALLED", 10),   # install was earlier
                self.rec(5, "KB1", "FAILED", 5), self.rec(5, "KB2", "INSTALLED", 1)]    # other patch: still counts
        o = out(self.key, rows)
        assert o[self.key] == 4
        assert o["failedPatchRecords"] == 4

    def test_later_install_of_the_same_patch_clears_older_failure(self):
        rows = [self.rec(1, "KB-A", "FAILED", 400), self.rec(1, "KB-A", "INSTALLED", 30)]
        assert out(self.key, rows)[self.key] == 0

    def test_a_different_patch_never_clears_a_failure(self):
        # A cumulative update that keeps failing stays counted while daily definition updates install.
        rows = [self.rec(1, "KB-A", "FAILED", 40), self.rec(1, "KB-B", "INSTALLED", 30)]
        assert out(self.key, rows)[self.key] == 1
        t = NOW - 10 * DAY
        rows = [{"deviceId": 1, "kbNumber": "KB-A", "status": "FAILED", "timestamp": t},
                {"deviceId": 1, "kbNumber": "KB-B", "status": "INSTALLED", "installedAt": t + 25 * 3600}]
        assert out(self.key, rows)[self.key] == 1

    def test_different_patch_at_same_stamp_does_not_clear(self):
        t = NOW - 3 * DAY
        rows = [{"deviceId": 1, "kbNumber": "KB-CU", "status": "FAILED", "timestamp": t},
                {"deviceId": 1, "kbNumber": "KB-MSRT", "status": "INSTALLED", "installedAt": t}]
        assert out(self.key, rows)[self.key] == 1

    def test_different_patch_within_a_day_does_not_clear(self):
        t = NOW - 3 * DAY
        rows = [{"deviceId": 1, "kbNumber": "KB-CU", "status": "FAILED", "timestamp": t},
                {"deviceId": 1, "kbNumber": "KB-MSRT", "status": "INSTALLED", "installedAt": t + 60}]
        assert out(self.key, rows)[self.key] == 1
        rows[1]["installedAt"] = t + 2 * DAY
        assert out(self.key, rows)[self.key] == 1

    def test_later_install_on_different_device_does_not_clear(self):
        rows = [self.rec(1, "KB-A", "FAILED", 5), self.rec(2, "KB-A", "INSTALLED", 1)]
        assert out(self.key, rows)[self.key] == 1

    def test_unresolved_failure_counts_for_sixty_days_then_ages_out(self):
        rows = [self.rec(1, "KB-A", "FAILED", 59), self.rec(1, "KB-B", "INSTALLED", 500)]
        o = out(self.key, rows)
        assert o[self.key] == 1 and o["failedPatchRecordsAgedOut"] == 0
        rows = [self.rec(1, "KB-A", "FAILED", 61), self.rec(1, "KB-B", "INSTALLED", 30)]
        o = out(self.key, rows)
        assert o[self.key] == 0 and o["failedPatchRecordsAgedOut"] == 1

    def test_a_patch_still_missing_fails_again_inside_the_window(self):
        # NinjaOne records a fresh FAILED on the next scan, so an aged-out failure does not hide a missing patch
        rows = [self.rec(1, "KB-A", "FAILED", 90), self.rec(1, "KB-A", "FAILED", 2)]
        o = out(self.key, rows)
        assert o[self.key] == 1 and o["failedPatchRecordsAgedOut"] == 1

    def test_old_unresolved_failure_counts_and_old_resolved_does_not(self):
        assert out(self.key, [self.rec(1, "K", "FAILED", 45)])[self.key] == 1
        assert out(self.key, [self.rec(1, "K", "FAILED", 45), self.rec(1, "K", "INSTALLED", 40)])[self.key] == 0

    def test_undated_failed_counts(self):
        assert out(self.key, [{"deviceId": 1, "kbNumber": "KB1", "status": "FAILED"}])[self.key] == 1

    def test_string_and_int_device_ids_match(self):
        rows = [self.rec("1", "K", "FAILED", 5), self.rec(1, "K", "INSTALLED", 1)]
        assert out(self.key, rows)[self.key] == 0

    def test_equal_stamps_resolve(self):
        t = NOW - 3 * DAY
        rows = [{"deviceId": 1, "kbNumber": "K", "status": "FAILED", "timestamp": t},
                {"deviceId": 1, "kbNumber": "K", "status": "INSTALLED", "installedAt": t}]
        assert out(self.key, rows)[self.key] == 0

    def test_ms_or_future_installed_does_not_resolve(self):
        for bad in (NOW * 1000, NOW + 30 * DAY):
            rows = [self.rec(1, "K", "FAILED", 3),
                    {"deviceId": 1, "kbNumber": "K", "status": "INSTALLED", "installedAt": bad}]
            assert out(self.key, rows)[self.key] == 1

    def test_failed_prefers_timestamp_over_installed_at(self):
        # timestamp is recent, installedAt is ancient: the failure is judged by timestamp and counts.
        rows = [self.rec(1, "K", "FAILED", 2, field="timestamp", installedAt=NOW - 90 * DAY)]
        assert out(self.key, rows)[self.key] == 1

    def test_unhashable_and_empty_ids_do_not_crash_or_match(self):
        rows = [{"deviceId": [], "kbNumber": [], "name": {}, "status": "FAILED"},
                {"deviceId": "", "kbNumber": "K", "status": "FAILED"},
                {"deviceId": True, "kbNumber": "K", "status": "FAILED"},
                {"deviceId": 1, "kbNumber": [], "name": "", "status": "INSTALLED", "installedAt": NOW}]
        assert out(self.key, rows)[self.key] == 0

    def test_no_readable_history_is_not_evaluated(self):
        for body in ([], {}, {"results": []}, {"error": "unauthorized", "status": 401}, {"results": "x"}, "text",
                     [None, "x", 5], [{"foo": 1}], {"devices": [], "results": []}):
            assert not_evaluated(self.key, body), body

    def test_device_list_beside_an_error_body_is_not_evaluated(self):
        devices = [{"id": 1, "nodeClass": "MAC"}]
        for body in ({"devices": devices, "error": "unauthorized", "status": 401},
                     {"devices": devices, "results": [], "statusCode": 403},
                     {"devices": devices, "results": [], "status": "Error"},
                     {"devices": devices, "results": [], "errors": ["refused"]},
                     {"statusCode": 500, "response": {"devices": devices, "results": []}},
                     {"result": {"status": "Error", "apiResponse": {"devices": devices, "results": []}}}):
            assert not_evaluated(self.key, body), body

    def test_device_list_without_a_history_key_is_not_evaluated(self):
        devices = [{"id": 1, "nodeClass": "WINDOWS_WORKSTATION"}]
        for body in ({"devices": devices},
                     {"devices": devices, "resultCode": "FAILURE"},
                     {"devices": devices, "results": [], "resultCode": "FAILURE"},
                     {"devices": devices, "osPatchInstalls": None},
                     {"devices": devices, "osPatchInstalls": {"resultCode": "FAILURE"}},
                     {"devices": devices, "osPatchInstalls": {"resultCode": "FAILURE", "results": []}},
                     {"devices": devices, "osPatchInstalls": {"error": "unauthorized", "results": []}}):
            assert not_evaluated(self.key, body), body

    def test_history_under_os_patch_installs_is_read(self):
        devices = [{"id": 1, "nodeClass": "WINDOWS_WORKSTATION"}]
        failed = [self.rec(1, "K", "FAILED", 5)]
        for part in (failed, {"results": failed}):
            assert out(self.key, {"devices": devices, "osPatchInstalls": part})[self.key] == 1, part
        for part in ([], {"results": []}):
            assert out(self.key, {"devices": devices, "osPatchInstalls": part})[self.key] == 0, part

    def test_empty_filler_beside_os_patch_installs_does_not_hide_failures(self):
        # A merged body can carry an empty "results" or "data" filler beside the explicit history slot.
        devices = [{"id": 1, "nodeClass": "WINDOWS_WORKSTATION"}]
        failed = [self.rec(1, "K", "FAILED", 5)]
        for filler in ("results", "data"):
            for part in (failed, {"results": failed}):
                body = {"devices": devices, filler: [], "osPatchInstalls": part}
                assert out(self.key, body)[self.key] == 1, body
        # ...and the other way round: an empty osPatchInstalls filler does not hide failures under results or data.
        for empty in ([], {"results": []}):
            for slot in ("results", "data"):
                body = {"devices": devices, "osPatchInstalls": empty, slot: failed}
                assert out(self.key, body)[self.key] == 1, body
        # Two non-empty slots are both read: unrelated installs under osPatchInstalls do not hide a failure under
        # results or data, and an install of the same patch in one slot still clears a failure in the other.
        other = [self.rec(1, "OTHER", "INSTALLED", 2)]
        for slot in ("results", "data"):
            assert out(self.key, {"devices": devices, "osPatchInstalls": other, slot: failed})[self.key] == 1
            assert out(self.key, {"devices": devices, "osPatchInstalls": failed, slot: other})[self.key] == 1
            cleared = [self.rec(1, "K", "INSTALLED", 1)]
            assert out(self.key, {"devices": devices, "osPatchInstalls": cleared, slot: failed})[self.key] == 0
        # Every slot empty is still a readable, clean history for in-scope devices.
        assert out(self.key, {"devices": devices, "osPatchInstalls": [], "results": [], "data": []})[self.key] == 0

    def test_readable_empty_history_for_in_scope_devices_is_zero(self):
        body = {"devices": [{"id": 1, "nodeClass": "MAC"}], "results": []}
        assert out(self.key, body)[self.key] == 0
        assert not_evaluated(self.key, {"devices": [{"id": 1, "nodeClass": "APPLE_IOS"}], "results": []})

    def test_installed_only_history_is_zero(self):
        assert out(self.key, [self.rec(1, "K", "INSTALLED", 2)])[self.key] == 0
