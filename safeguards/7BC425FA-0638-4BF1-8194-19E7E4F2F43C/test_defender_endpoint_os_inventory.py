"""isEndpointOsInventoryReadComplete for Windows Defender: operating systems in the machine inventory.

Read from GET /api/machines after IS merges the @odata.nextLink pages into `value`. The key says only that the read
was whole; normalised osPlatform values go in osPlatforms and Token-Service matches them against an advisory's no-fix
platforms (for example Windows Server 2012 R2). Synthetic data only. Fail closed: anything not a whole read is None.
Every case also runs compiled the way Token-Service runs it (tools/restricted_sandbox.py)."""
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KEY = "isEndpointOsInventoryReadComplete"


def native():
    spec = importlib.util.spec_from_file_location("mde_os_inventory", HERE / (KEY + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform


def sandboxed():
    spec = importlib.util.spec_from_file_location("restricted_sandbox_mde_os", ROOT / "tools" / "restricted_sandbox.py")
    sandbox = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sandbox)
    return sandbox.load((HERE / (KEY + ".py")).read_text(), "<transformation>")["transform"]


@pytest.fixture(params=[native, sandboxed], ids=["native", "sandbox"])
def run(request):
    transform = request.param()

    def go(body):
        out = transform(body)
        return out["transformedResponse"], out["additionalInfo"]["dataCollection"]
    return go


def machine(i, platform, status="onboarded"):
    m = {"id": "machine-" + str(i), "computerDnsName": "host" + str(i) + ".example.invalid", "onboardingStatus": status}
    if platform is not None:
        m["osPlatform"] = platform
    return m


def test_platforms_are_normalised_unique_sorted_and_counted(run):
    body = {"value": [machine(1, "WindowsServer2012R2"), machine(2, "Windows Server 2012 R2", "CanBeOnboarded"),
                      machine(3, "Windows11"), machine(4, None), machine(5, "  ")]}
    r, dc = run(body)
    assert r[KEY] is True and dc["status"] == "success"
    assert r["osPlatforms"] == ["windows11", "windowsserver2012r2"]
    assert r["osPlatformCounts"] == {"windows11": 1, "windowsserver2012r2": 2}
    assert r["machinesRead"] == 5 and r["unknownPlatformCount"] == 2


def test_no_machines_is_a_measured_empty_list(run):
    r, dc = run({"value": []})
    assert r[KEY] is True and r["osPlatforms"] == [] and dc["status"] == "success"


def test_partial_or_broken_reads_are_not_evaluated(run):
    cases = [{"value": [machine(1, "WindowsServer2012R2")], "@odata.nextLink": "https://api.example.invalid/next"},
             {"value": [machine(1, "Windows11")], "truncated": True}, {"value": "x"}, {"value": ["x"]},
             {"error": {"code": "Forbidden"}}, None, "not json", 42]
    for body in cases:
        r, dc = run(body)
        assert r[KEY] is None and "osPlatforms" not in r and dc["status"] == "error", body


def test_a_partial_read_names_its_error_code(run):
    r, dc = run({"value": [], "@odata.nextLink": "https://api.example.invalid/next"})
    assert r[KEY] is None and dc["errorCode"] == "partial_read"
