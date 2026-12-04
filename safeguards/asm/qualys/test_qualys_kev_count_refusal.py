"""Qualys: known exploited vulnerabilities from the RTI QDS factor, the host asset count, and account refusals
that Integration-Service hands over as data (vendorErrorAsResponse).

knownExploitedVulnCount counts open detections whose RTI factor names the CISA catalogue. A zero is graded only
when Qualys echoes show_qds_factors=1 and the open detections carry RTI factors; a truncated reply is a lower
bound. externalAssetInventoryCount and hasHardwareAssetInventory also read the QPS host asset count. Qualys
answers an unregistered account (code 2003) with HTTP 409 and an inactive one (2002) with 403: both are the
customer's to fix and are coded vendor_refusal with text the diagnosis reads as an authentication failure.
Synthetic data only.
"""
import copy
import importlib.util
import json
import pathlib

import pytest

HERE = pathlib.Path(__file__).parent


def load(name):
    spec = importlib.util.spec_from_file_location("qualys_kev_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(name, payload):
    out = load(name).transform(copy.deepcopy(payload))
    key = next(iter(out["transformedResponse"]))
    return out["transformedResponse"][key], out["additionalInfo"]


def echo(**params):
    rows = [{"KEY": "action", "VALUE": "list"}] + [{"KEY": k, "VALUE": v} for k, v in params.items()]
    return {"PARAM_LIST": {"PARAM": rows}}


def rti(text):
    return {"QDS": {"@severity": "HIGH", "#text": "90"},
            "QDS_FACTORS": {"QDS_FACTOR": [{"@name": "RTI", "#text": text}, {"@name": "CVSS", "#text": "9.8"}]}}


def detection(status="Active", qid="100001", factors=None):
    row = {"QID": qid, "STATUS": status, "SEVERITY": "4"}
    row.update(factors or {})
    return row


def reply(rows, request=None, warning=None):
    response = {"HOST_LIST": {"HOST": [{"ID": "1", "DETECTION_LIST": {"DETECTION": rows}}]}}
    if warning:
        response["WARNING"] = warning
    output = {"RESPONSE": response}
    if request is not None:
        output["REQUEST"] = request
    return {"HOST_LIST_VM_DETECTION_OUTPUT": output}


ASKED = echo(show_qds="1", show_qds_factors="1", status="New,Active,Re-Opened,Fixed")
TRUNCATED = {"CODE": "1980", "TEXT": "1000 record limit exceeded.", "URL": "https://example.invalid/?id_min=2"}


# --- knownExploitedVulnCount ------------------------------------------------------------------------------------

def test_open_detections_marked_cisa_are_counted():
    rows = [detection(factors=rti("Easy_Exploit,Cisa_Known_Exploited_Vulns")),
            detection(qid="100002", factors=rti("CISA Exploited")),
            detection(qid="100003", factors=rti("Easy_Exploit"))]
    value, info = run("knownexploitedvulncount", reply(rows, ASKED))
    assert value == 2 and info["dataCollection"]["status"] == "success"


def test_a_fixed_cisa_detection_is_not_counted():
    rows = [detection(status="Fixed", factors=rti("Cisa_Known_Exploited_Vulns")), detection(factors=rti("Easy_Exploit"))]
    assert run("knownexploitedvulncount", reply(rows, ASKED))[0] == 0


def test_a_single_detection_and_factor_as_objects_are_read():
    row = detection(factors={"QDS_FACTORS": {"QDS_FACTOR": {"name": "RTI", "text": "Cisa_Known_Exploited_Vulns"}}})
    payload = reply([], ASKED)
    payload["HOST_LIST_VM_DETECTION_OUTPUT"]["RESPONSE"]["HOST_LIST"]["HOST"] = {"ID": "1", "DETECTION_LIST": {"DETECTION": row}}
    assert run("knownexploitedvulncount", payload)[0] == 1


def test_no_open_detection_with_factors_asked_is_a_measured_zero():
    payload = {"HOST_LIST_VM_DETECTION_OUTPUT": {"REQUEST": ASKED, "RESPONSE": {"DATETIME": "2026-12-04T00:00:00Z"}}}
    value, info = run("knownexploitedvulncount", payload)
    assert value == 0 and info["dataCollection"]["status"] == "success"


@pytest.mark.parametrize("payload", [
    reply([detection(factors=rti("Easy_Exploit"))]),                       # factors never echoed as asked
    reply([detection()], ASKED),                                            # asked, but no RTI factor came back
    reply([detection(factors=rti(""))], ASKED),                             # RTI factor with empty text
    reply([detection(factors={"QDS_FACTORS": {"QDS_FACTOR": [               # RTI text under a key not read
        {"@name": "RTI", "_text": "Cisa_Known_Exploited_Vulns"}]}})], ASKED),
    {"HOST_LIST_VM_DETECTION_OUTPUT": {"RESPONSE": {"DATETIME": "2026-12-04T00:00:00Z"}}},
])
def test_a_zero_without_proof_the_indicators_were_read_is_not_graded(payload):
    value, info = run("knownexploitedvulncount", payload)
    assert value is None and info["dataCollection"]["errorCode"] == "not_measured"


def test_a_truncated_detection_list_is_a_partial_read_with_its_lower_bound():
    rows = [detection(factors=rti("Cisa_Known_Exploited_Vulns"))]
    value, info = run("knownexploitedvulncount", reply(rows, ASKED, TRUNCATED))
    assert value is None and info["dataCollection"]["errorCode"] == "partial_read"
    assert info["evaluation"]["additionalFindings"] == ["known exploited vulnerabilities on the pages read: at least 1"]


@pytest.mark.parametrize("payload", [{"HOST_LIST_VM_DETECTION_OUTPUT": {"RESPONSE": {"HOST_LIST": {"HOST": ["junk"]}}}},
                                     reply(["junk"], ASKED), {}, "not json"])
def test_an_unreadable_detection_list_is_not_graded(payload):
    value, info = run("knownexploitedvulncount", payload)
    assert value is None and info["dataCollection"]["errorCode"] == "not_measured"


# --- host asset count -------------------------------------------------------------------------------------------

def count_reply(count, code="SUCCESS"):
    return {"ServiceResponse": {"responseCode": code, "count": count}}


@pytest.mark.parametrize("count", [1, "1543"])
def test_a_host_asset_count_is_the_inventory_count(count):
    value, info = run("externalassetinventorycount", count_reply(count))
    assert value == int(count) and info["dataCollection"]["status"] == "success"


def test_a_zero_host_asset_count_is_not_graded_but_is_a_measured_no_inventory():
    value, info = run("externalassetinventorycount", count_reply(0))
    assert value is None and info["dataCollection"]["errorCode"] == "no_data"
    value, info = run("hashardwareassetinventory", count_reply(0))
    assert value is False and info["dataCollection"]["status"] == "success"


def test_a_positive_host_asset_count_is_a_hardware_inventory():
    assert run("hashardwareassetinventory", count_reply(12))[0] is True


@pytest.mark.parametrize("name", ["externalassetinventorycount", "hashardwareassetinventory"])
def test_no_asset_management_api_access_is_a_scope_the_customer_grants(name):
    value, info = run(name, count_reply(None, "UNAUTHORIZED"))
    assert value is None
    assert info["dataCollection"]["errorCode"] == "scope_not_granted"
    assert "Asset Management" in info["dataCollection"]["requiredScope"]


@pytest.mark.parametrize("name", ["externalassetinventorycount", "hashardwareassetinventory"])
@pytest.mark.parametrize("payload", [count_reply(None, "INVALID_REQUEST"), count_reply("many"), count_reply(True),
                                     count_reply(-1)])
def test_an_unreadable_host_asset_count_stays_ours(name, payload):
    value, info = run(name, payload)
    assert value is None and info["dataCollection"]["errorCode"] == "not_measured"


@pytest.mark.parametrize("name", ["externalassetinventorycount", "hashardwareassetinventory"])
def test_a_web_console_host_is_a_setting_the_customer_corrects(name):
    payload = {"vendorErrorAsResponse": {"status": 404, "bodyContains": "404 - Page Not Found", "body": {
        "message": "Vendor returned HTTP 404 with a non-JSON body", "bodyExcerpt": "<html><head><title>404 - Page Not Found</title>"}}}
    value, info = run(name, payload)
    assert value is None and info["dataCollection"]["errorCode"] == "invalid_setting"
    assert info["dataCollection"]["invalidFields"] == ["baseURL"]


@pytest.mark.parametrize("name", ["externalassetinventorycount", "hashardwareassetinventory"])
def test_another_404_handed_over_stays_ours(name):
    payload = {"vendorErrorAsResponse": {"status": 404, "bodyContains": "x", "body": {"message": "no such route"}}}
    value, info = run(name, payload)
    assert value is None and info["dataCollection"]["errorCode"] == "not_measured"


# --- refusals handed over as data -------------------------------------------------------------------------------

EIGHT = ["patchcompliancepercentage", "meantimetoremediatecritical", "criticalvulnerabilitycount",
         "endoflifesoftwaredetected", "externalassetinventorycount", "hashardwareassetinventory",
         "knownexploitedvulncount"]


def envelope(status, code, text):
    return {"vendorErrorAsResponse": {"status": status, "bodyContains": text[:20],
                                      "body": {"SIMPLE_RETURN": {"RESPONSE": {"CODE": code, "TEXT": text}}}}}


@pytest.mark.parametrize("name", EIGHT)
@pytest.mark.parametrize("payload,code", [
    (envelope(409, "2003", "Registration must be completed before API requests will be served"), "2003"),
    (envelope(403, "2002", "This account is inactive."), "2002"),
    ({"vendorErrorAsResponse": {"status": 409, "bodyContains": "Registration",
                                "body": "<SIMPLE_RETURN><RESPONSE><CODE>2003</CODE></RESPONSE></SIMPLE_RETURN>"}}, "2003"),
])
def test_an_unregistered_or_inactive_account_is_the_customers_to_fix(name, payload, code):
    value, info = run(name, payload)
    assert value is None and info["dataCollection"]["errorCode"] == "vendor_refusal"
    reason = info["dataCollection"]["errors"][0]
    assert "authentication failed" in reason and ("code " + code) in reason
    assert load(name).QUALYS_LOGIN_FIXES[code] in reason


@pytest.mark.parametrize("name", EIGHT)
def test_a_concurrency_409_handed_over_stays_ours(name):
    value, info = run(name, envelope(409, "1960", "This API cannot be run again until 1 currently running instance has finished."))
    assert value is None and info["dataCollection"]["errorCode"] != "vendor_refusal"


def test_the_host_asset_count_block_is_identical_in_both_readers():
    blocks = set()
    for name in ["externalassetinventorycount", "hashardwareassetinventory"]:
        text = (HERE / (name + ".py")).read_text()
        start = text.index("# --- Qualys host asset count")
        blocks.add(text[start:text.index("# --- end Qualys host asset count", start)])
    assert len(blocks) == 1




# --- the production sandbox answers the same -----------------------------------------------------------------------

def sandboxed(name):
    import sys
    tools = HERE.parent.parent.parent / "tools"
    sys.path.insert(0, str(tools))
    try:
        import restricted_sandbox
    finally:
        sys.path.remove(str(tools))
    return restricted_sandbox.load((HERE / (name + ".py")).read_text())["transform"]


def comparable(result):
    result = copy.deepcopy(result)
    result["additionalInfo"]["metadata"].pop("evaluatedAt", None)
    return json.dumps(result, sort_keys=True, default=str)


@pytest.mark.parametrize("name,payload", [
    ("knownexploitedvulncount", reply([detection(factors=rti("Cisa_Known_Exploited_Vulns"))], ASKED)),
    ("knownexploitedvulncount", reply([detection(factors=rti("Easy_Exploit"))], ASKED)),
    ("knownexploitedvulncount", reply([detection(factors=rti("Cisa_Known_Exploited_Vulns"))], ASKED, TRUNCATED)),
    ("externalassetinventorycount", count_reply("42")),
    ("externalassetinventorycount", count_reply(None, "UNAUTHORIZED")),
    ("hashardwareassetinventory", count_reply(0)),
    ("endoflifesoftwaredetected", envelope(409, "2003", "Registration must be completed")),
    ("criticalvulnerabilitycount", {"vendorErrorAsResponse": {"status": 409, "bodyContains": "Registration",
                                    "body": "<CODE>2003</CODE>"}}),
])
def test_each_new_path_answers_the_same_in_the_sandbox(name, payload):
    assert comparable(sandboxed(name)(copy.deepcopy(payload))) == comparable(load(name).transform(copy.deepcopy(payload)))
