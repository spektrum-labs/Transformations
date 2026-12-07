"""The ProjectDiscovery coverage gate: a discovery that did not complete, and resolving hosts that did not answer.

A. The Integration Service reports discoveryStatus (ok, empty, error, timeout, partial). error, timeout and partial
   mean the discovered surface is incomplete, so a scan of it reads like a capped scan: no finding is None (Not
   evaluated), a finding still fails. No discoveryStatus, ok and empty read as before.
B. A domainResults host "unresponsive" with reason no_address has no address and is not counted. Any other
   unresponsive host (no_answer, another reason, no reason) was not scanned, because the scan reaches only ports
   443/80. Those hosts are named in the reasons and never graded, however many there are, until the scan covers other
   ports: the result stands. Only a scan in which no host answered at all is partial.

SYNTHETIC bodies only (example.test names). Each transform runs in the Token-Service sandbox replica when
RestrictedPython is installed, else as plain Python.
"""
import copy
import importlib.util
import pathlib
from datetime import datetime

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TAG = "coveragegate"
try:
    import RestrictedPython  # noqa: F401
    spec = importlib.util.spec_from_file_location("restricted_sandbox_" + TAG, ROOT / "tools" / "restricted_sandbox.py")
    sandbox = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sandbox)
    load_code = sandbox.load
except ImportError:
    def load_code(code, filename):
        ns = {"__name__": TAG + "_sandbox"}
        exec(compile(code, filename, "exec"), ns)
        return ns

COUNT_KEYS = {
    "criticalvulnerabilitycount": "criticalVulnerabilityCount",
    "knownexploitedvulncount": "knownExploitedVulnCount",
    "knownexploitedhighvulncount": "knownExploitedHighVulnCount",
    "epsshighriskcriticalvulncount": "epssHighRiskCriticalVulnCount",
    "epsshighriskhighvulncount": "epssHighRiskHighVulnCount",
}
NUCLEI = {"nuclei_transform": "noCriticalFindings"}
FINDING_KEYS = dict(COUNT_KEYS, **NUCLEI)
OTHER = {"isasmenabled": "isASMEnabled", "externalassetinventorycount": "externalAssetInventoryCount",
         "iscontinuousdiscoveryenabled_scan": "isContinuousDiscoveryEnabled"}
ALL = dict(FINDING_KEYS, **OTHER)
MODULES = {n: load_code((HERE / (n + ".py")).read_text(), n + ".py")["transform"] for n in ALL}

# One finding that every finding key counts: critical, KEV-tagged, a CVE with a high EPSS percentile.
FINDING = {"template-id": "synthetic-kev", "matched-at": "https://h0.example.test/",
           "info": {"name": "synthetic-kev", "severity": "critical", "tags": ["cve", "kev"],
                    "classification": {"cve-id": ["CVE-2000-0001"], "epss-percentile": 0.99, "epss-score": 0.5}}}
INCOMPLETE = ["error", "timeout", "partial"]


def ok(i):
    return {"domain": "h" + str(i) + ".example.test", "status": "success", "findingsCount": 0}


def dead(i, reason="no_answer"):
    row = {"domain": "dead" + str(i) + ".example.test", "status": "unresponsive", "findingsCount": 0}
    if reason is not None:
        row["reason"] = reason
    return row


def chronic(i):
    return {"domain": "slow" + str(i) + ".example.test", "status": "unresponsive", "reason": "scan_timed_out",
            "consecutiveTimeouts": 2, "findingsCount": 0}


def body(answered=20, unanswered=(), excluded=0, findings=(), **extra):
    """A completed scan: ``answered`` hosts scanned, the ``unanswered`` domainResults rows, and ``excluded``
    chronic unresponsiveHosts outside domainResults (so the scan is short by exactly those)."""
    results = [ok(i) for i in range(answered)] + list(unanswered)
    b = {"status": "success", "primaryDomain": "example.test", "findings": [copy.deepcopy(f) for f in findings],
         "total": len(findings), "templatesScanned": 1200, "errors": [], "domainResults": results,
         "domainsScanned": len(results), "totalDiscovered": len(results) + excluded,
         "domainsCapped": False, "timestamp": datetime.utcnow().isoformat()}
    if excluded:
        b["unresponsiveHosts"] = [chronic(i) for i in range(excluded)]
    b.update(extra)
    return b


def run(name, b):
    return MODULES[name](copy.deepcopy(b))


def value(name, out):
    return out["transformedResponse"][ALL[name]]


def errors(out):
    return out["additionalInfo"]["dataCollection"]["errors"]


def evaluation(out):
    return out["additionalInfo"]["evaluation"]


def assert_not_evaluated(out, *needles):
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"
    text = " | ".join(errors(out))
    for needle in needles:
        assert needle in text, text


def clean_value(name):
    """What a full, clean scan reads for ``name``."""
    return {"nuclei_transform": True, "isasmenabled": True, "externalassetinventorycount": 20,
            "iscontinuousdiscoveryenabled_scan": True}.get(name, 0)


# --- A. discovery status -------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(ALL))
def test_baseline_clean_scan_measures(name):
    assert value(name, run(name, body())) == clean_value(name)


@pytest.mark.parametrize("name", sorted(ALL))
@pytest.mark.parametrize("status", INCOMPLETE)
def test_incomplete_discovery_without_findings_is_not_evaluated(name, status):
    out = run(name, body(discoveryStatus=status, discoveryError="synthetic"))
    assert value(name, out) is None
    assert_not_evaluated(out, "Subdomain discovery of example.test did not complete (" + status + ")")


@pytest.mark.parametrize("name", sorted(FINDING_KEYS))
@pytest.mark.parametrize("status", INCOMPLETE)
def test_incomplete_discovery_with_a_finding_still_fails(name, status):
    out = run(name, body(findings=[FINDING], discoveryStatus=status))
    assert value(name, out) == (False if name == "nuclei_transform" else 1)
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert any("did not complete (" + status + ")" in r for r in evaluation(out)["failReasons"])


@pytest.mark.parametrize("name", sorted(ALL))
@pytest.mark.parametrize("status", ["ok", "empty", "OK", None])
def test_complete_or_missing_discovery_reads_as_before(name, status):
    b = body() if status is None else body(discoveryStatus=status)
    out = run(name, b)
    assert value(name, out) == clean_value(name)
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("name", sorted(FINDING_KEYS))
@pytest.mark.parametrize("status", ["ok", "empty", None])
def test_complete_or_missing_discovery_with_a_finding_reads_as_before(name, status):
    b = body(findings=[FINDING]) if status is None else body(findings=[FINDING], discoveryStatus=status)
    out = run(name, b)
    assert value(name, out) == (False if name == "nuclei_transform" else 1)
    assert not any("did not complete" in r for r in evaluation(out)["failReasons"])


@pytest.mark.parametrize("name", sorted(ALL))
@pytest.mark.parametrize("status", ["unknown_value", "", True])
def test_unrecognised_discovery_status_fails_closed(name, status):
    out = run(name, body(discoveryStatus=status))
    assert value(name, out) is None
    assert_not_evaluated(out, "did not complete (unrecognised status)")


@pytest.mark.parametrize("name", sorted(FINDING_KEYS))
def test_surface_exclusion_never_clears_incomplete_discovery(name):
    # 19 scanned + 1 chronic host excluded would be a complete surface; the discovery behind it is not.
    b = body(answered=19, excluded=1, domainsCapped=True)
    assert value(name, run(name, b)) == clean_value(name)
    out = run(name, dict(b, discoveryStatus="timeout"))
    assert value(name, out) is None
    assert_not_evaluated(out, "did not complete (timeout)")


# --- B. resolving hosts that did not answer --------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(ALL))
def test_no_address_hosts_read_as_before(name):
    out = run(name, body(unanswered=[dead(i, "no_address") for i in range(10)]))
    expected = 30 if name == "externalassetinventorycount" else clean_value(name)
    assert value(name, out) == expected
    assert not any("did not answer" in r for r in evaluation(out)["passReasons"])


NOTE = "resolving host(s) of example.test did not answer on ports 443/80 and were not scanned: "
GATED_KEYS = sorted(FINDING_KEYS) + ["isasmenabled"]


def passes(out):
    return " | ".join(evaluation(out)["passReasons"])


@pytest.mark.parametrize("name", GATED_KEYS)
def test_unanswered_hosts_stand_and_are_named(name):
    # One host, then a majority of the hosts that resolved (the old ceiling allowed 2 of 20): both stand.
    few = run(name, body(answered=19, unanswered=[dead(0)]))
    assert value(name, few) == clean_value(name)
    assert "1 " + NOTE + "dead0.example.test" in passes(few)
    many = run(name, body(answered=5, unanswered=[dead(i) for i in range(15)], excluded=1, domainsCapped=True))
    assert value(name, many) == clean_value(name)
    assert "15 " + NOTE + "dead0.example.test" in passes(many)
    assert many["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("name", sorted(FINDING_KEYS))
@pytest.mark.parametrize("answered, silent", [(19, 1), (5, 15)])
def test_unanswered_hosts_with_a_finding_still_fail_as_evidence(name, answered, silent):
    out = run(name, body(answered=answered, unanswered=[dead(i) for i in range(silent)], findings=[FINDING]))
    assert value(name, out) == (False if name == "nuclei_transform" else 1)
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert str(silent) + " " + NOTE in passes(out)
    assert not any("more than" in r for r in evaluation(out)["failReasons"])


@pytest.mark.parametrize("name", GATED_KEYS)
def test_unanswered_hosts_padded_by_no_address_names_stand(name):
    # 10 answered + 80 no_address + 10 no_answer: the no_address names are not counted, the 10 are named, nothing flips.
    gone = [dead(i, "no_address") for i in range(80)]
    out = run(name, body(answered=10, unanswered=gone + [dead(100 + i) for i in range(10)]))
    assert value(name, out) == clean_value(name)
    assert "10 " + NOTE in passes(out)
    assert "dead80.example.test" not in passes(out) and "dead0.example.test" not in passes(out)


def test_capped_scan_with_unanswered_hosts_keeps_only_its_cap_rule():
    # 1 answered + 24 no_answer, 500 discovered, capped: no unanswered-host ceiling applies. isASMEnabled stands (a
    # capped scan still shows ASM ran) and names them; the count keys keep the cap rule, not an unanswered-host one.
    b = body(answered=1, unanswered=[dead(i) for i in range(24)], totalDiscovered=500, domainsCapped=True)
    asm = run("isasmenabled", b)
    assert value("isasmenabled", asm) is True
    assert "24 " + NOTE in passes(asm)
    for name in sorted(FINDING_KEYS):
        out = run(name, b)
        assert value(name, out) is None
        assert_not_evaluated(out, "Only 25 of 500 discovered host(s) of example.test were scanned")
        assert not any("more than" in e for e in errors(out))


@pytest.mark.parametrize("name", GATED_KEYS)
@pytest.mark.parametrize("silent", [1, 3])
def test_no_host_answered_is_not_evaluated(name, silent):
    out = run(name, body(answered=0, unanswered=[dead(i) for i in range(silent)]))
    assert value(name, out) is None
    assert_not_evaluated(out, "no host answered, so nothing was scanned")


@pytest.mark.parametrize("name", GATED_KEYS)
@pytest.mark.parametrize("reason", [None, "dns_error", "timeout", "No_Address"])
def test_missing_or_other_reason_counts_as_unanswered_in_the_note(name, reason):
    out = run(name, body(answered=10, unanswered=[dead(i, reason) for i in range(5)]))
    assert value(name, out) == clean_value(name)
    assert "5 " + NOTE in passes(out)


@pytest.mark.parametrize("name", GATED_KEYS)
def test_unanswered_hosts_without_a_discovered_count_stand(name):
    b = body(answered=19, unanswered=[dead(0)])
    del b["totalDiscovered"]
    out = run(name, b)
    assert value(name, out) == clean_value(name)
    assert "1 " + NOTE in passes(out)


@pytest.mark.parametrize("name", ["externalassetinventorycount", "iscontinuousdiscoveryenabled_scan"])
def test_unanswered_hosts_do_not_touch_discovery_keys(name):
    out = run(name, body(answered=10, unanswered=[dead(i) for i in range(10)]))
    assert value(name, out) == clean_value(name)


# --- isASMEnabled now applies the whole scan gate --------------------------------------------------------------

@pytest.mark.parametrize("extra", [{"templatesScanned": 0}, {"findings": "none"}, {"total": 5}, {"error": True},
                                   {"domainsResponsive": 0}])
def test_isasmenabled_reads_the_full_scan_gate(extra):
    b = body()
    b.update(extra)
    out = run("isasmenabled", b)
    assert value("isasmenabled", out) is None
    assert out["additionalInfo"]["dataCollection"]["status"] == "error"


def test_isasmenabled_capped_scan_still_shows_asm_ran():
    assert value("isasmenabled", run("isasmenabled", body(totalDiscovered=45, domainsCapped=True))) is True
