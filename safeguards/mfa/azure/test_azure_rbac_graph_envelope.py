"""isRBACImplemented (Microsoft Entra ID, mfa/azure) reads the Graph roleAssignments envelope.

The workflow output key 'rbac' holds the body of GET /v1.0/roleManagement/directory/roleAssignments
unchanged: {"@odata.context": ..., "value": [...]}, with @odata.nextLink or paginationTruncated when the
read is partial. Fixtures are synthetic. Every case runs as plain Python and compiled the way
Token-Service runs it (tools/restricted_sandbox.py).
"""
import importlib.util
import json
from pathlib import Path

import pytest

PATH = Path(__file__).resolve().parent / "isrbacimplemented.py"
ROOT = PATH.parents[3]
KEY = "isRBACImplemented"
CTX = "https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleAssignments"
ASSIGNMENTS = [
    {"id": "a1", "principalId": "p1", "roleDefinitionId": "r1", "directoryScopeId": "/"},
    {"id": "a2", "principalId": "p2", "roleDefinitionId": "r2", "directoryScopeId": "/"},
]


def native():
    spec = importlib.util.spec_from_file_location("entra_isrbacimplemented", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.transform


def sandboxed():
    spec = importlib.util.spec_from_file_location("restricted_sandbox_rbac", ROOT / "tools" / "restricted_sandbox.py")
    sandbox = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sandbox)
    return sandbox.load(PATH.read_text(), "<transformation>")["transform"]


@pytest.fixture(params=["native", "sandbox"])
def run(request):
    transform = native() if request.param == "native" else sandboxed()
    return lambda rbac: transform({"rbac": rbac})


def envelope(items, **extra):
    body = {"@odata.context": CTX, "value": items}
    body.update(extra)
    return body


def not_evaluated(out, text=None):
    assert out["transformedResponse"][KEY] is None
    info = out["additionalInfo"]
    assert info["dataCollection"]["status"] == "error"
    assert info["dataCollection"]["errors"]
    reason = info["evaluation"]["failReasons"][0]
    assert reason.startswith("Not evaluated:")
    if text:
        assert text in reason


def test_list_non_empty_passes(run):
    out = run(ASSIGNMENTS)
    assert out["transformedResponse"][KEY] is True
    assert out["additionalInfo"]["evaluation"]["passReasons"] == ["RBAC is implemented with 2 role assignments"]
    assert out["additionalInfo"]["transformation"]["inputSummary"]["rbacAssignments"] == 2


def test_list_empty_fails(run):
    out = run([])
    assert out["transformedResponse"][KEY] is False
    assert out["additionalInfo"]["evaluation"]["failReasons"] == ["No RBAC role assignments found"]
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"


def test_null_is_empty_list(run):
    out = run(None)
    assert out["transformedResponse"][KEY] is False
    assert out["additionalInfo"]["transformation"]["inputSummary"]["rbacAssignments"] == 0


def test_envelope_non_empty_passes(run):
    out = run(envelope(ASSIGNMENTS))
    assert out["transformedResponse"][KEY] is True
    assert out["additionalInfo"]["transformation"]["inputSummary"]["rbacAssignments"] == 2
    assert out["additionalInfo"]["evaluation"]["passReasons"] == ["RBAC is implemented with 2 role assignments"]


def test_envelope_empty_complete_fails(run):
    out = run(envelope([]))
    assert out["transformedResponse"][KEY] is False
    assert out["additionalInfo"]["dataCollection"]["status"] == "success"
    assert out["additionalInfo"]["evaluation"]["failReasons"] == ["No RBAC role assignments found"]


def test_envelope_empty_partial_nextlink_not_evaluated(run):
    out = run(envelope([], **{"@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}))
    not_evaluated(out, "partial")


def test_envelope_empty_partial_truncated_not_evaluated(run):
    not_evaluated(run(envelope([], paginationTruncated=True)), "partial")


def test_envelope_non_empty_partial_passes_and_says_partial(run):
    for extra in ({"@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}, {"paginationTruncated": True}):
        out = run(envelope(ASSIGNMENTS, **extra))
        assert out["transformedResponse"][KEY] is True
        info = out["additionalInfo"]
        assert info["transformation"]["inputSummary"] == {"rbacAssignments": 2, "partialRead": True}
        assert any("partial" in w for w in info["validation"]["warnings"])
        assert any("partial" in r for r in info["evaluation"]["passReasons"])
        assert info["dataCollection"]["status"] == "success"


def test_missing_key_not_evaluated(run):
    for payload in ({}, {"roleAssignments": ASSIGNMENTS}):
        for transform in (native(), sandboxed()):
            not_evaluated(transform(payload), "without an 'rbac' key")


def test_graph_error_body_not_evaluated(run):
    body = {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}}
    not_evaluated(run(body), "Graph error")


def test_other_shapes_not_evaluated(run):
    for value, name in (("admin", "text"), (5, "a number"), (True, "a true/false value"),
                        ({"role": "x"}, "without a 'value' list"), ({"value": "x"}, "without a 'value' list"),
                        ({}, "without a 'value' list")):
        not_evaluated(run(value), name)


def test_json_text_input_and_wrapper(run):
    transform = native()
    assert transform(json.dumps({"rbac": envelope(ASSIGNMENTS)}))["transformedResponse"][KEY] is True
    assert transform({"response": {"rbac": envelope(ASSIGNMENTS)}})["transformedResponse"][KEY] is True


@pytest.mark.parametrize("data", [
    {"rbac": {"value": []}, "paginationTruncated": True},
    {"rbac": {"value": []}, "paginationStats": {"rbac": {"paginationTruncated": True}}},
    {"rbac": {"value": [], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}},
    {"rbac": {"value": [], "paginationTruncated": True}},
    {"rbac": [], "paginationTruncated": True},
])
def test_each_partial_signal_empty_not_evaluated(data):
    for transform in (native(), sandboxed()):
        not_evaluated(transform(data), "partial")


@pytest.mark.parametrize("data", [
    {"rbac": {"value": ASSIGNMENTS}, "paginationTruncated": True},
    {"rbac": {"value": ASSIGNMENTS}, "paginationStats": {"rbac": {"paginationTruncated": True}}},
])
def test_top_level_partial_signals_non_empty_passes_with_warning(data):
    for transform in (native(), sandboxed()):
        out = transform(data)
        assert out["transformedResponse"][KEY] is True
        assert any("partial" in w for w in out["additionalInfo"]["validation"]["warnings"])


@pytest.mark.parametrize("data", [
    {"rbac": {"value": ASSIGNMENTS}, "paginationStats": "x"},
    {"rbac": {"value": ASSIGNMENTS}, "paginationStats": {"rbac": 5}},
])
def test_odd_pagination_stats_do_not_crash(data):
    for transform in (native(), sandboxed()):
        assert transform(data)["transformedResponse"][KEY] is True


@pytest.mark.parametrize("items", [[None], [{}], [1, "x"], {"value": [None]}])
def test_items_that_are_not_assignments_not_evaluated(run, items):
    not_evaluated(run(items), "not role assignments")


def test_only_qualifying_items_counted(run):
    out = run([None, {}, {"principalId": "p"}])
    assert out["transformedResponse"][KEY] is True
    assert out["additionalInfo"]["transformation"]["inputSummary"]["rbacAssignments"] == 1
