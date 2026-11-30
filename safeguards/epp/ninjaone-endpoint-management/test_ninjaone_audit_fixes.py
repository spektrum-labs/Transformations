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

    def test_majority_evaluated_still_passes(self):
        body = [self.win(i, True) for i in range(5)] + [self.mac(10)]
        assert out(self.key, body)[self.key] is True


class TestScanFailureCount:
    key = "scanFailureCount"

    def rec(self, dev, kb, status, days_ago):
        return {"deviceId": dev, "kbNumber": kb, "status": status, "installedAt": NOW - days_ago * DAY}

    def test_window_and_later_install(self):
        rows = [self.rec(1, "KB1", "FAILED", 5),                        # counts
                self.rec(2, "KB1", "FAILED", 40),                       # outside window
                self.rec(3, "KB1", "FAILED", 10), self.rec(3, "KB1", "INSTALLED", 2),   # resolved
                self.rec(4, "KB1", "FAILED", 2), self.rec(4, "KB1", "INSTALLED", 10),   # install was earlier
                self.rec(5, "KB1", "FAILED", 5), self.rec(5, "KB2", "INSTALLED", 1)]    # other patch
        o = out(self.key, rows)
        assert o[self.key] == 3
