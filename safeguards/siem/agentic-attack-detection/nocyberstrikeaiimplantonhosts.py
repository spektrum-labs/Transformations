"""
Transformation: noCyberstrikeaiImplantOnHosts
Vendor: Microsoft  |  Category: SIEM
Product: Agentic Attack Detection (Microsoft Defender for Endpoint advanced hunting, One-Click)
Evaluates: No match for the hunt 'CyberStrikeAI implant persistence and file names' on the customer's hosts in the last 30 days.
API Source: huntCyberstrikeaiImplant (POST /api/advancedqueries/run, a fixed query that ends in | summarize Hits=count())

The query is fixed text in the Integration-Service definition, built from the open-source
ThreatDefence agentic-attack-detections content (MIT). The result is a single row carrying the hit count; no device, account or command is returned.

True:  the query ran (Schema and Results present) and matched nothing in the lookback.
False: the query ran and matched; the reasons name the rule, framework and confidence.
Not evaluated (None with a dataCollection error): an empty, error or unrecognised body, a
result that is not the expected shape, or a count that is not a non-negative integer.
A True means "no match in the lookback", never "not compromised". Upstream has not tested
its rules against a captured intrusion, so every rule is experimental.
"""
import json
from datetime import datetime, timezone

# ---- per-file constants (the rest of this file is identical across the family) ----
KEY = 'noCyberstrikeaiImplantOnHosts'
CLAIM = 'CyberStrikeAI implant persistence and file names'
RULE = 'CyberStrikeAI implant persistence and file names'
FRAMEWORK = 'cyberstrikeai'
CONFIDENCE = 'high'
LOOKBACK_DAYS = 30
UPSTREAM_PATH = 'frameworks/cyberstrikeai/sentinel/hunting/03-implant-persistence-and-file-names.kql'
UPSTREAM = 'ThreatDefence/agentic-attack-detections 2.11.1'
# ---- end of per-file constants ----

WRAPPERS = ("apiResponse", "api_response", "response", "result", "Output")
MAX_LISTED = 10


def to_obj(raw):
    """A parsed JSON value, or None for an empty or unparseable body."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        text = raw.strip()
        if text == "":
            return None
        try:
            return json.loads(text)
        except Exception:
            return None
    return raw


def unwrap(raw):
    """(body, validation) with the Token-Service envelope and Integration-Service wrappers removed."""
    validation = {"status": "unknown", "errors": [], "warnings": ["Legacy input format - no schema validation performed"]}
    cur = to_obj(raw)
    if isinstance(cur, dict) and "validation" in cur and "data" in cur:
        if isinstance(cur.get("validation"), dict):
            validation = cur.get("validation")
        cur = to_obj(cur.get("data"))
    for depth in range(8):
        if not isinstance(cur, dict):
            break
        if isinstance(cur.get("Results"), list) or isinstance(cur.get("Schema"), list):
            break
        nxt = None
        for w in WRAPPERS:
            if isinstance(cur.get(w), (dict, str)):
                nxt = to_obj(cur.get(w))
                break
        if nxt is None and isinstance(cur.get("data"), (dict, str)):
            nxt = to_obj(cur.get("data"))
        if nxt is None:
            break
        cur = nxt
    return cur, validation


def envelope_error(obj):
    """A short reason when obj is an error envelope rather than an advanced-hunting result, else None."""
    if not isinstance(obj, dict):
        return None
    err = obj.get("error")
    if err is True or isinstance(err, (str, dict)):
        detail = obj.get("message") or err
        if isinstance(detail, dict):
            detail = detail.get("message") or detail.get("code") or json.dumps(detail)[:200]
        return "the query did not return results: " + str(detail)[:300]
    code = obj.get("statusCode")
    if code is None:
        code = obj.get("status_code")
    if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
        return "the query returned HTTP " + str(code)
    if "PSError" in obj:
        return "the query did not return results: " + str(obj.get("PSError"))[:300]
    return None


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, api_errors=None, findings=None):
    """Standardized transformation response (CONTRIBUTING.md)."""
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if api_err_list else "success", "errors": api_err_list},
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", []),
            },
            "transformation": {"status": "success", "errors": [], "inputSummary": input_summary or {}},
            "evaluation": {
                "passReasons": pass_reasons or [],
                "failReasons": fail_reasons or [],
                "recommendations": recommendations or [],
                "additionalFindings": findings or [],
            },
            "metadata": {
                "evaluatedAt": datetime.now(timezone.utc).isoformat(),
                "schemaVersion": "2.0",
                "transformationId": KEY,
                "vendor": "Microsoft Defender for Endpoint",
                "product": "Agentic Attack Detection",
                "category": "SIEM",
                "rule": RULE,
                "framework": FRAMEWORK,
                "confidence": CONFIDENCE,
                "lookbackDays": LOOKBACK_DAYS,
                "upstream": UPSTREAM,
            },
        },
    }


def not_measured(validation, reason):
    """None with dataCollection status "error", so Token-Service records Not evaluated, not Failed."""
    return create_response(
        result={KEY: None},
        validation=validation,
        fail_reasons=[reason],
        recommendations=["Check that Microsoft Defender for Endpoint is connected through Microsoft One-Click with "
                         "advanced hunting (AdvancedQuery.Read.All) consented, then run the check again."],
        api_errors=[reason],
    )


def as_count(value):
    """A non-negative int count, or None. Booleans and floats are not counts."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def result_rows(body):
    """(rows, None) for an advanced-hunting result, or (None, reason)."""
    if not isinstance(body, dict):
        return None, "the response is not an advanced-hunting result"
    why = envelope_error(body)
    if why:
        return None, why
    rows = body.get("Results")
    if not isinstance(rows, list) or not isinstance(body.get("Schema"), list):
        return None, "the response carries no Schema and Results arrays, so the query cannot be shown to have run"
    return rows, None


def window():
    return "the last " + str(LOOKBACK_DAYS) + " days"


def judge(validation, rows):
    """One row with a non-negative integer Hits: 0 is True, more is False."""
    if len(rows) != 1 or not isinstance(rows[0], dict):
        return not_measured(validation, CLAIM + " was not evaluated: the hunt returned " + str(len(rows)) +
                            " row(s) where exactly one row carrying the hit count was expected.")
    hits = as_count(rows[0].get("Hits"))
    if hits is None:
        return not_measured(validation, CLAIM + " was not evaluated: the hunt's Hits value is not a "
                            "non-negative whole number.")
    summary = {"hits": hits, "lookbackDays": LOOKBACK_DAYS, "rule": RULE, "framework": FRAMEWORK,
               "confidence": CONFIDENCE}
    if hits == 0:
        return create_response(
            result={KEY: True},
            validation=validation,
            pass_reasons=["The hunt '" + RULE + "' ran in Microsoft Defender advanced hunting and matched nothing in " +
                          window() + ". This is not proof that nothing happened: the rule is experimental and "
                          "only sees what Defender records."],
            input_summary=summary,
        )
    grade = ("alert-grade (specific to the framework)" if CONFIDENCE == "high"
             else "hunt-grade (baseline before alerting: legitimate tools can match)")
    return create_response(
        result={KEY: False},
        validation=validation,
        fail_reasons=["The hunt '" + RULE + "' (" + FRAMEWORK + ", " + CONFIDENCE + " confidence, " + grade +
                      ") matched " + str(hits) + " time(s) in " + window() + "."],
        recommendations=["Run the same hunt in Microsoft Defender advanced hunting to see the matching devices and "
                         "commands (upstream file " + UPSTREAM_PATH + "), and investigate them as a lead, not a "
                         "verdict. If the activity is an authorised test or a known tool, record it as such."],
        input_summary=summary,
    )


def transform(input):
    validation = {"status": "unknown", "errors": [], "warnings": []}
    try:
        body, validation = unwrap(input)
        rows, why = result_rows(body)
        if why:
            return not_measured(validation, CLAIM + " was not evaluated: " + why + ".")
        return judge(validation, rows)
    except Exception as e:
        return not_measured(validation, "Transformation error: " + str(e)[:300])
