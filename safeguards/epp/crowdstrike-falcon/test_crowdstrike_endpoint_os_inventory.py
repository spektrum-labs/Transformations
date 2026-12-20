"""isEndpointOsInventoryReadComplete: operating systems on Falcon-managed hosts, for advisories' no-fix platforms.

Read from GET /devices/combined/devices/v1 after IS merges the cursor pages into `resources`. The key says only that
the read was whole; normalised os_version values go in osPlatforms and Token-Service matches them against an
advisory's no-fix platforms (for example Windows Server 2012 R2). Synthetic data only. Fail closed: anything not a
whole read is None. Every case also runs compiled the way Token-Service runs it (tools/restricted_sandbox.py)."""
import importlib.util
import pathlib

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
KEY = "isEndpointOsInventoryReadComplete"


def native():
    spec = importlib.util.spec_from_file_location("cs_os_inventory", HERE / (KEY + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform


def sandboxed():
    spec = importlib.util.spec_from_file_location("restricted_sandbox_cs_os", ROOT / "tools" / "restricted_sandbox.py")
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


def host(i, os_version=None):
    h = {"device_id": "dev" + str(i), "platform_name": "Windows", "product_type_desc": "Server"}
    if os_version is not None:
        h["os_version"] = os_version
    return h


def body(hosts, total=None, **meta):
    m = {"pagination": {"total": len(hosts) if total is None else total}}
    m.update(meta)
    return {"resources": hosts, "meta": m, "errors": []}


def test_platforms_are_normalised_unique_sorted_and_counted(run):
    r, dc = run(body([host(1, "Windows Server 2012 R2"), host(2, "windows server 2012 r2"),
                      host(3, "Windows Server 2022"), host(4), host(5, "")]))
    assert r[KEY] is True and dc["status"] == "success"
    assert r["osPlatforms"] == ["windowsserver2012r2", "windowsserver2022"]
    assert r["osPlatformCounts"] == {"windowsserver2012r2": 2, "windowsserver2022": 1}
    assert r["hostsRead"] == 5 and r["unknownPlatformCount"] == 2


def test_no_hosts_is_a_measured_empty_list(run):
    r, dc = run(body([], total=0))
    assert r[KEY] is True and r["osPlatforms"] == [] and dc["status"] == "success"


def test_partial_or_broken_reads_are_not_evaluated(run):
    cases = [body([host(1, "Windows Server 2012")], total=4), body([host(1), host(1)]), {"resources": [host(1)]},
             body([host(1)], truncated=True), body(["x"]), body([{"os_version": "Windows Server 2012"}]),
             {"errors": [{"code": 500, "message": "boom"}]}, None, "not json"]
    for b in cases:
        r, dc = run(b)
        assert r[KEY] is None and "osPlatforms" not in r and dc["status"] == "error", b


def test_a_missing_hosts_scope_is_named(run):
    b = {"resources": [], "errors": [{"code": 403, "message": "access denied, scope not permitted"}], "meta": {}}
    r, dc = run(b)
    assert r[KEY] is None and dc["errorCode"] == "scope_not_granted" and dc["requiredScope"] == "Hosts: Read"
