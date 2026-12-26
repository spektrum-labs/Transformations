"""
Transformation: noAgenticAttackIndicatorMatches
Vendor: Microsoft  |  Category: SIEM
Product: Agentic Attack Detection (Microsoft Defender for Endpoint advanced hunting, One-Click)
Evaluates: No high- or medium-confidence agentic attack address or domain in Defender network events in the last 14 days.
API Source: runIndicatorSweep (POST /api/advancedqueries/run, a fixed query that ends in | take 200)

The query is fixed text in the Integration-Service definition, built from the open-source
ThreatDefence agentic-attack-detections content (MIT). Each result row is a public indicator with its framework, confidence, type and hit count; no device, account or customer address is returned.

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
KEY = 'noAgenticAttackIndicatorMatches'
CLAIM = 'Agentic attack framework indicator sweep (high and medium confidence addresses and domains)'
RULE = 'Agentic attack framework indicator sweep (high and medium confidence addresses and domains)'
FRAMEWORK = 'all'
CONFIDENCE = 'high and medium'
LOOKBACK_DAYS = 14
UPSTREAM_PATH = 'iocs/indicators.csv'
UPSTREAM = 'ThreatDefence/agentic-attack-detections 2.11.1'
ROW_CAP = 200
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
    """Zero rows is True. Each row is (Framework, Confidence, Type, Indicator, Hits>0); any row is False."""
    matches = []
    by_framework = {}
    for row in rows:
        if not isinstance(row, dict):
            return not_measured(validation, CLAIM + " was not evaluated: a result row is not an object.")
        hits = as_count(row.get("Hits"))
        confidence = row.get("Confidence")
        framework = row.get("Framework")
        kind = row.get("Type")
        indicator = row.get("Indicator")
        if (hits is None or hits == 0 or confidence not in ("high", "medium") or kind not in ("ipv4", "domain")
                or not isinstance(framework, str) or not framework or not isinstance(indicator, str) or not indicator):
            return not_measured(validation, CLAIM + " was not evaluated: a result row is not in the expected shape "
                                "(Framework, Confidence high or medium, Type ipv4 or domain, Indicator, Hits above 0).")
        matches.append({"framework": framework, "confidence": confidence, "type": kind, "indicator": indicator,
                        "hits": hits})
        key = framework + " (" + confidence + ")"
        by_framework[key] = by_framework.get(key, 0) + hits
    summary = {"matchedIndicators": len(matches), "lookbackDays": LOOKBACK_DAYS, "rowCap": ROW_CAP,
               "byFrameworkAndConfidence": by_framework}
    if not matches:
        return create_response(
            result={KEY: True},
            validation=validation,
            pass_reasons=["No high- or medium-confidence agentic attack address or domain was seen in Microsoft "
                          "Defender network events in " + window() + ". This is not proof that nothing happened: "
                          "addresses are reassigned and the list only holds what has been reported."],
            input_summary=summary,
        )
    parts = []
    for key in sorted(by_framework):
        parts.append(key + ": " + str(by_framework[key]))
    capped = " (the result is capped at " + str(ROW_CAP) + " rows, so there may be more)" if len(rows) >= ROW_CAP else ""
    high = [m for m in matches if m["confidence"] == "high"]
    return create_response(
        result={KEY: False},
        validation=validation,
        fail_reasons=[str(len(matches)) + " known agentic attack indicator(s) were seen in " + window() + capped +
                      ", " + str(len(high)) + " of them high confidence. Hits by framework: " + "; ".join(parts) + "."],
        recommendations=["Look up each indicator in Microsoft Defender advanced hunting to find the devices involved. "
                         "High-confidence indicators are specific to a framework; medium ones (mostly reported "
                         "addresses) need checking against the reported and review dates before acting."],
        input_summary=summary,
        findings=matches[:MAX_LISTED],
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
