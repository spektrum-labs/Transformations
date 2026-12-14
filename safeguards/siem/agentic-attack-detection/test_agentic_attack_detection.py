"""Tests for the Agentic Attack Detection transforms (Defender advanced hunting, One-Click).

Synthetic data only: documentation address ranges (RFC 5737) and .example domains.
"""
import importlib.util
import json
from pathlib import Path

import pytest

HERE = Path(__file__).parent
HUNTS = {
    "noagentcliattacktoolsonhosts": ("noAgentCliAttackToolsOnHosts", "medium"),
    "nocairnonhosts": ("noCairnOnHosts", "high"),
    "nopentagionhosts": ("noPentagiOnHosts", "high"),
    "nohexstrikeonhosts": ("noHexstrikeOnHosts", "high"),
    "nocyberstrikeaiimplantonhosts": ("noCyberstrikeaiImplantOnHosts", "high"),
    "nohermesattackmodeonhosts": ("noHermesAttackModeOnHosts", "medium"),
    "nostrixonhosts": ("noStrixOnHosts", "medium"),
}
SWEEP = ("noagenticattackindicatormatches", "noAgenticAttackIndicatorMatches")
NO_EVIDENCE = (None, {}, "", "not json", [], {"error": True, "message": "HTTP 403"},
               {"error": {"code": "InvalidAuthenticationToken"}}, {"statusCode": 429}, {"PSError": "timeout"},
               {"Results": [{"Hits": 0}]}, {"Schema": [{"Name": "Hits", "Type": "Int64"}]})
SCHEMA = [{"Name": "Hits", "Type": "Int64"}]
SWEEP_SCHEMA = [{"Name": n, "Type": "String"} for n in ("Framework", "Confidence", "Type", "Indicator")] + SCHEMA


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def hunt_body(hits):
    return {"Stats": {}, "Schema": SCHEMA, "Results": [{"Hits": hits}]}


def row(indicator="192.0.2.10", kind="ipv4", confidence="high", framework="artex", hits=2):
    return {"Framework": framework, "Confidence": confidence, "Type": kind, "Indicator": indicator, "Hits": hits}


def sweep_body(rows):
    return {"Schema": SWEEP_SCHEMA, "Results": rows}


def verdict(out, key):
    return out["transformedResponse"][key]


def not_evaluated(out, key):
    return verdict(out, key) is None and out["additionalInfo"]["dataCollection"]["status"] == "error" and \
        out["additionalInfo"]["dataCollection"]["errors"]


@pytest.mark.parametrize("name", sorted(HUNTS))
def test_hunt_with_no_hits_passes_and_says_it_is_not_proof(name):
    key, _ = HUNTS[name]
    out = load(name).transform(hunt_body(0))
    assert verdict(out, key) is True
    reason = out["additionalInfo"]["evaluation"]["passReasons"][0]
    assert "30 days" in reason and "not proof" in reason
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("name", sorted(HUNTS))
def test_hunt_with_hits_fails_with_rule_framework_and_confidence(name):
    key, confidence = HUNTS[name]
    module = load(name)
    out = module.transform(hunt_body(3))
    assert verdict(out, key) is False
    reason = out["additionalInfo"]["evaluation"]["failReasons"][0]
    assert module.RULE in reason and module.FRAMEWORK in reason and confidence + " confidence" in reason
    assert "3 time(s)" in reason
    assert out["additionalInfo"]["metadata"]["confidence"] == confidence


@pytest.mark.parametrize("name", sorted(HUNTS))
def test_hunt_without_evidence_is_not_evaluated(name):
    key, _ = HUNTS[name]
    module = load(name)
    for body in NO_EVIDENCE:
        assert not_evaluated(module.transform(body), key), body


@pytest.mark.parametrize("name", sorted(HUNTS))
def test_hunt_result_in_the_wrong_shape_is_not_evaluated(name):
    key, _ = HUNTS[name]
    module = load(name)
    bad = [
        {"Schema": SCHEMA, "Results": []},
        {"Schema": SCHEMA, "Results": [{"Hits": 0}, {"Hits": 0}]},
        hunt_body(True), hunt_body(False), hunt_body(-1), hunt_body("0"), hunt_body(0.0), hunt_body(None),
        {"Schema": SCHEMA, "Results": [{"Count": 0}]},
        {"Schema": SCHEMA, "Results": ["0"]},
    ]
    for body in bad:
        assert not_evaluated(module.transform(body), key), body


@pytest.mark.parametrize("name", sorted(HUNTS))
def test_hunt_reads_every_wrapper_and_encoding(name):
    key, _ = HUNTS[name]
    module = load(name)
    for wrapped in (
        json.dumps(hunt_body(0)),
        json.dumps(hunt_body(0)).encode("utf-8"),
        {"apiResponse": hunt_body(0)},
        {"response": {"result": json.dumps(hunt_body(0))}},
        {"data": hunt_body(0), "validation": {"status": "passed", "errors": [], "warnings": []}},
    ):
        assert verdict(module.transform(wrapped), key) is True


def test_sweep_with_no_rows_passes():
    module = load(SWEEP[0])
    out = module.transform(sweep_body([]))
    assert verdict(out, SWEEP[1]) is True
    assert "14 days" in out["additionalInfo"]["evaluation"]["passReasons"][0]


def test_sweep_with_matches_fails_and_lists_findings_by_framework():
    module = load(SWEEP[0])
    rows = [row(), row("c2.example", "domain", "medium", "hermes", 5), row("198.51.100.7", framework="cairn strix", hits=1)]
    out = module.transform(sweep_body(rows))
    assert verdict(out, SWEEP[1]) is False
    reason = out["additionalInfo"]["evaluation"]["failReasons"][0]
    assert reason.startswith("3 known agentic attack indicator(s)") and "2 of them high confidence" in reason
    assert "hermes (medium): 5" in reason and "artex (high): 2" in reason
    findings = out["additionalInfo"]["evaluation"]["additionalFindings"]
    assert [f["indicator"] for f in findings] == ["192.0.2.10", "c2.example", "198.51.100.7"]
    assert "capped" not in reason


def test_sweep_findings_are_capped_and_a_full_page_says_there_may_be_more():
    module = load(SWEEP[0])
    rows = [row("192.0.2." + str(i % 250), hits=1) for i in range(module.ROW_CAP)]
    out = module.transform(sweep_body(rows))
    assert verdict(out, SWEEP[1]) is False
    assert len(out["additionalInfo"]["evaluation"]["additionalFindings"]) == module.MAX_LISTED
    assert "capped at 200" in out["additionalInfo"]["evaluation"]["failReasons"][0]


def test_sweep_without_evidence_or_with_a_bad_row_is_not_evaluated():
    module = load(SWEEP[0])
    for body in NO_EVIDENCE[:9]:
        assert not_evaluated(module.transform(body), SWEEP[1]), body
    bad_rows = [
        row(confidence="low"), row(kind="sha256"), row(hits=0), row(hits=True), row(hits="2"),
        row(framework=""), row(indicator=""), "192.0.2.10", {"Indicator": "192.0.2.10"},
    ]
    for bad in bad_rows:
        assert not_evaluated(module.transform(sweep_body([row(), bad])), SWEEP[1]), bad


def _scaffold(name):
    """The file with its per-file constants block and its judge() removed."""
    text = (HERE / (name + ".py")).read_text(encoding="utf-8")
    head, rest = text.split("# ---- per-file constants", 1)
    _, tail = rest.split("# ---- end of per-file constants ----", 1)
    before_judge, after = tail.split("def judge(", 1)
    _, after_judge = after.split("\ndef transform(", 1)
    return before_judge + "def transform(" + after_judge


def test_the_family_shares_one_scaffold():
    """Every file is the same code apart from its constants and its judge(), so a fix lands in all of them."""
    names = sorted(HUNTS) + [SWEEP[0]]
    first = _scaffold(names[0])
    for name in names[1:]:
        assert _scaffold(name) == first, name
    judges = {}
    for name in sorted(HUNTS):
        text = (HERE / (name + ".py")).read_text(encoding="utf-8")
        judges[name] = text[text.index("def judge("):text.index("\ndef transform(")]
    assert len(set(judges.values())) == 1


def test_criteria_registry_has_every_key_listed_for_this_integration_only():
    keys_dir = HERE.parents[2] / "contracts" / "criteria-registry" / "keys"
    for key, _ in list(HUNTS.values()) + [(SWEEP[1], None)]:
        entry = json.loads((keys_dir / (key + ".json")).read_text(encoding="utf-8"))
        assert entry["integrationPolicy"] == "listed"
        assert [i["name"] for i in entry["allowedIntegrations"]] == ["Agentic Attack Detection"]
        assert entry["polarity"] == "good_when_true" and entry["valueType"] == "boolean"
