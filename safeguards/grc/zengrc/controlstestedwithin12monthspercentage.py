"""Transformation: controlsTestedWithin12MonthsPercentage - ZenGRC, GET /api/v2/control-health/details (paged).

Percentage of the tenant's controls whose last completed assessment (last_assessed_at) falls within the last 365 days.
A control with no last_assessed_at has never been tested and counts against. Rounded to one decimal. A read whose
distinct controls do not equal the vendor's total_count, a partial page read, an empty control list, an error body or an unreadable
assessment date is not measured (None).
"""
import json
from datetime import datetime, timedelta


def extract_validation(input_data):
    if isinstance(input_data, dict) and "validation" in input_data and isinstance(input_data["validation"], dict):
        return input_data["validation"]
    return {"status": "unknown", "errors": [], "warnings": ["Legacy input format - no schema validation performed"]}


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    """Standardized 5-section transformation response."""
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    response_metadata = {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "2.0"}
    if metadata:
        response_metadata.update(metadata)
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if api_err_list else "success", "errors": api_err_list},
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", []),
            },
            "transformation": {
                "status": "error" if transform_err_list else "success",
                "errors": transform_err_list,
                "inputSummary": input_summary or {},
            },
            "evaluation": {
                "passReasons": pass_reasons or [],
                "failReasons": fail_reasons or [],
                "recommendations": recommendations or [],
                "additionalFindings": additional_findings or [],
            },
            "metadata": response_metadata,
        },
    }


WRAPPERS = ["result", "response", "apiResponse", "api_response", "Output", "_response_data", "items", "results"]
VENDOR = "ZenGRC"
CATEGORY = "grc"
WINDOW_DAYS = 365


def error_in(cur):
    """A short error string when a vendor/IS error body is in hand, else None."""
    if cur.get("errors") or cur.get("error") is True or isinstance(cur.get("error"), (str, dict)):
        detail = cur.get("errors") or cur.get("error") or cur.get("message") or "error"
        return json.dumps(detail)[:300]
    code = cur.get("status_code") or cur.get("statusCode")
    if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
        return "HTTP " + str(code) + ": " + json.dumps(cur.get("message") or cur.get("detail") or "")[:200]
    return None


def raw_body(input):
    # A {data, validation} envelope means Token-Service passed the undrilled response.
    if isinstance(input, dict) and "validation" in input:
        return input.get("data")
    return input


def not_measured(key, problem, validation):
    return create_response(
        result={key: None},
        validation=validation,
        fail_reasons=[problem],
        api_errors=[problem],
        metadata={"transformationId": key, "vendor": VENDOR, "category": CATEGORY},
    )


def parse_when(value):
    """A naive UTC datetime from a ZenGRC date ("2026-01-15") or date-time ("2026-01-15T15:37:29", with or without an
    offset; an offset is converted to UTC); None when the value is not a readable date."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    if when.tzinfo is not None:
        offset = when.utcoffset()
        if offset is not None:
            when = when - offset
    return when.replace(tzinfo=None)


def truncated_marker(cur):
    """True when a dict carries any engine marker of a cut-off paged read, or a next page that was never read.

    A merged read clears links.next's cursor; a cursor or href still present means the engine stopped before the
    end of the list (for example a paging block that does not match the vendor's), so the list is incomplete.
    """
    if cur.get("paginationTruncated") is True or cur.get("truncated") is True:
        return True
    links = cur.get("links")
    nxt = links.get("next") if isinstance(links, dict) else None
    if not isinstance(nxt, dict):
        return False
    meta = nxt.get("meta")
    if isinstance(meta, dict):
        if meta.get("truncated") is True:
            return True
        cursor = meta.get("cursor")
        if isinstance(cursor, str) and cursor.strip():
            return True
    href = nxt.get("href")
    return isinstance(href, str) and href.strip() != ""


def read_list(input, output_key, list_key, is_record, noun, require_report=True):
    """(records, envelope, None) for a complete ZenGRC list under `list_key` whose entries satisfy `is_record`,
    else (None, None, problem).

    The workflow step wraps the paged body under `output_key` and, with reportPagination, states whether the engine
    stopped early as paginationStats.<output_key>.paginationTruncated. A merged cursor read also marks a cut-off
    under links.next.meta.truncated. A read flagged truncated by any marker is not scored, and with `require_report`
    neither is one whose completeness was never reported (a bare list, or a step without reportPagination).
    Token-Service may hand the dict, a wrapper ({"apiResponse": {...}}), or a JSON string.
    """
    cur = raw_body(input)
    envelope = None
    truncated = False
    reported = False
    for depth in range(8):
        if isinstance(cur, str):
            try:
                cur = json.loads(cur)
            except Exception:
                return None, None, "ZenGRC returned text that is not JSON; nothing to evaluate."
        if isinstance(cur, list):
            records = [r for r in cur if isinstance(r, dict)]
            if not records:
                return None, None, "ZenGRC returned an empty " + noun + " list; nothing to evaluate."
            if len(records) != len(cur) or not all(is_record(r) for r in records):
                return None, None, "The list does not hold ZenGRC " + noun + " records, so it cannot be scored."
            if truncated:
                return None, None, "The " + noun + " read was cut off before the end of the list (" + str(len(records)) + " records read); a partial read is not scored."
            if require_report and not reported:
                return None, None, ("The " + noun + " read was not reported complete (paginationStats." + output_key
                                    + ".paginationTruncated is missing or not false), so the list cannot be scored.")
            return records, envelope, None
        if not isinstance(cur, dict):
            return None, None, "No ZenGRC " + noun + " list in the response; nothing to evaluate."
        if truncated_marker(cur):
            truncated = True
        stats = cur.get("paginationStats")
        report = stats.get(output_key) if isinstance(stats, dict) else None
        if isinstance(report, dict):
            if report.get("paginationTruncated") is True:
                truncated = True
            elif report.get("paginationTruncated") is False:
                reported = True
        problem = error_in(cur)
        if problem is not None:
            return None, None, "ZenGRC returned an error instead of the " + noun + " list: " + problem
        if list_key in cur and isinstance(cur.get(list_key), (list, str)):
            envelope = cur
            cur = cur.get(list_key)
            continue
        nxt = None
        for key in [output_key] + WRAPPERS + ["data"]:
            if key in cur and isinstance(cur.get(key), (dict, list, str)):
                nxt = cur.get(key)
                break
        if nxt is None:
            return None, None, "No ZenGRC " + noun + " list in the response; nothing to evaluate."
        cur = nxt
    return None, None, "No ZenGRC " + noun + " list in the response; nothing to evaluate."


def read_object(input, is_object, noun):
    """(obj, None) for a ZenGRC object satisfying `is_object` found at the body or under a wrapper, else (None, problem)."""
    cur = raw_body(input)
    for depth in range(8):
        if isinstance(cur, str):
            try:
                cur = json.loads(cur)
            except Exception:
                return None, "ZenGRC returned text that is not JSON; nothing to evaluate."
        if not isinstance(cur, dict):
            return None, "No ZenGRC " + noun + " in the response; nothing to evaluate."
        problem = error_in(cur)
        if problem is not None:
            return None, "ZenGRC returned an error instead of the " + noun + ": " + problem
        if is_object(cur):
            return cur, None
        nxt = None
        for key in WRAPPERS + ["data"]:
            if key in cur and isinstance(cur.get(key), (dict, str)):
                nxt = cur.get(key)
                break
        if nxt is None:
            return None, "No ZenGRC " + noun + " in the response; nothing to evaluate."
        cur = nxt
    return None, "No ZenGRC " + noun + " in the response; nothing to evaluate."


def as_number(value):
    """A float for an int/float (bools excluded, NaN excluded); None otherwise."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    v = float(value)
    return None if v != v else v


def is_health_row(r):
    return "control_id" in r and "last_assessed_at" in r


def transform(input):
    key = "controlsTestedWithin12MonthsPercentage"
    validation = extract_validation(input)
    rows, envelope, problem = read_list(input, "controlHealth", "controls", is_health_row, "control health", require_report=False)
    if problem is not None:
        return not_measured(key, problem, validation)
    total_count = (envelope or {}).get("total_count")
    if isinstance(total_count, bool) or not isinstance(total_count, int):
        return not_measured(key, "ZenGRC did not report a readable total_count for the control health list, so a complete read cannot be confirmed; not measured.", validation)
    seen = set()
    unique = []
    duplicates = 0
    for r in rows:
        cid = r.get("control_id")
        if cid is None:
            return not_measured(key, "A control health row carries no control_id; the list cannot be reconciled and is not scored.", validation)
        if cid in seen:
            duplicates += 1
            continue
        seen.add(cid)
        unique.append(r)
    if len(unique) != total_count:
        return not_measured(key, ("ZenGRC lists " + str(total_count) + " controls but " + str(len(unique)) + " distinct controls were read ("
                                  + str(duplicates) + " duplicate rows); the read is not complete and is not scored."), validation)
    rows = unique
    now = datetime.utcnow()
    cutoff = now - timedelta(days=WINDOW_DAYS)
    tested = 0
    never = 0
    future = 0
    for r in rows:
        raw = r.get("last_assessed_at")
        if raw is None or raw == "":
            never += 1
            continue
        when = parse_when(raw)
        if when is None:
            return not_measured(key, "A control carries an unreadable last_assessed_at value (" + json.dumps(raw)[:60] + "); not measured.", validation)
        if when > now + timedelta(days=1):
            future += 1
        elif when >= cutoff:
            tested += 1
    pct = round(100.0 * tested / len(rows), 1)
    text = (str(tested) + " of " + str(len(rows)) + " controls were assessed in the last " + str(WINDOW_DAYS) + " days (" + str(pct) + "%); "
            + str(never) + " have never been assessed" + ((", " + str(future) + " carry a future assessment date") if future else "") + ".")
    return create_response(
        result={key: pct, "controlsTotal": len(rows), "controlsTestedWithinWindow": tested, "controlsNeverAssessed": never,
                "controlsWithFutureAssessmentDate": future, "windowDays": WINDOW_DAYS},
        validation=validation,
        pass_reasons=[text],
        input_summary={"controlsTotal": len(rows), "controlsTestedWithinWindow": tested, "controlsNeverAssessed": never, key: pct},
        metadata={"transformationId": key, "vendor": VENDOR, "category": CATEGORY},
    )
