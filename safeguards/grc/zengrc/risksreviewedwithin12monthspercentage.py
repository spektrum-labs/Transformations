"""Transformation: risksReviewedWithin12MonthsPercentage - ZenGRC, GET /api/v2/risks (paged).

Percentage of the active risk register (every risk whose status is not Closed or Unfounded) whose review date falls
within the last 365 days. ZenGRC keeps the review date in a tenant-defined custom attribute; the transform reads the
custom attribute whose title names a review date (for example "Last Review Date"; a next/due/planned date is not
read). An active risk with no value in that attribute, or a future date, has not been reviewed and counts against. Rounded to one decimal. No active risk, a register
without a review-date attribute, an unreadable date, a partial read, an empty list or an error body is not
measured (None).
"""
import json
import re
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


INACTIVE = ("closed", "unfounded")
# A last-review-date title is built only from these words. Any other word (next, target, overdue, expected, by,
# reviewer, notes, ...) names a deadline, a plan, a person or something else, and disqualifies the attribute.
REVIEW_TITLE_WORDS = ("risk", "risks", "review", "reviewed", "reviews", "date", "dated", "of", "on", "the", "last",
                      "latest", "most", "recent", "recently", "approval", "approved", "approve", "completed",
                      "completion", "complete", "performed", "conducted", "assessment", "assessed", "and", "or")
LAST_REVIEW_HINTS = ("last", "latest", "recent", "recently", "approval", "approved", "approve", "completed",
                     "completion", "complete", "performed", "conducted")


def is_risk(r):
    return r.get("type") == "Risk" and "status" in r


def title_words(title):
    return [w for w in re.split("[^a-z0-9]+", str(title or "").strip().lower()) if w]


def review_attribute(risk):
    """(present, value, conflict): whether the risk carries a last-review-date custom attribute, its value, and
    whether several candidates disagree.

    A candidate's title is made only of review-date words (REVIEW_TITLE_WORDS) and names both a review and a date;
    any other word (next, target, overdue, by, reviewer, notes, ...) disqualifies it, so a deadline or a plan can
    never read as a completed review. A title with a last/approval/completed hint is preferred; among the attributes
    left, differing values are a conflict (not measured) rather than a dict-order guess.
    """
    attrs = risk.get("custom_attributes")
    if not isinstance(attrs, dict):
        return False, None, False
    candidates = []
    for attr in attrs.values():
        if not isinstance(attr, dict):
            continue
        words = title_words(attr.get("title"))
        if not words or any(w not in REVIEW_TITLE_WORDS for w in words):
            continue
        if not any(w.startswith("review") for w in words) or not any(w.startswith("date") for w in words):
            continue
        candidates.append((any(w in LAST_REVIEW_HINTS for w in words), attr.get("value")))
    if not candidates:
        return False, None, False
    preferred = [c for c in candidates if c[0]] or candidates
    values = []
    for hinted, value in preferred:
        if value not in values:
            values.append(value)
    if len(values) > 1:
        return True, None, True
    return True, values[0], False


def transform(input):
    key = "risksReviewedWithin12MonthsPercentage"
    validation = extract_validation(input)
    risks, envelope, problem = read_list(input, "risks", "data", is_risk, "risk")
    if problem is not None:
        return not_measured(key, problem, validation)
    active = [r for r in risks if str(r.get("status") or "").strip().lower() not in INACTIVE]
    if not active:
        return not_measured(key, "The ZenGRC risk register holds no active risk (" + str(len(risks)) + " closed or unfounded), so review coverage cannot be measured.", validation)
    carrying = [r for r in active if review_attribute(r)[0]]
    if not carrying:
        return not_measured(key, "No active risk carries a last-review-date custom attribute, so review coverage cannot be measured.", validation)
    now = datetime.utcnow()
    cutoff = now - timedelta(days=WINDOW_DAYS)
    reviewed = 0
    unreviewed = 0
    future = 0
    for r in active:
        present, raw, conflict = review_attribute(r)
        if conflict:
            return not_measured(key, "A risk carries several review-date attributes with different values (" + str(r.get("code") or r.get("id")) + "); not measured.", validation)
        if not present or raw is None or raw == "":
            unreviewed += 1
            continue
        when = parse_when(raw)
        if when is None:
            return not_measured(key, "A risk carries an unreadable review date (" + json.dumps(raw)[:60] + "); not measured.", validation)
        if when > now + timedelta(days=1):
            future += 1
            unreviewed += 1
        elif when >= cutoff:
            reviewed += 1
        else:
            unreviewed += 1
    pct = round(100.0 * reviewed / len(active), 1)
    text = (str(reviewed) + " of " + str(len(active)) + " active risks were reviewed in the last " + str(WINDOW_DAYS) + " days (" + str(pct) + "%); "
            + str(len(risks) - len(active)) + " closed or unfounded risks left out"
            + ((", " + str(future) + " carry a future review date and do not count as reviewed") if future else "") + ".")
    return create_response(
        result={key: pct, "activeRisks": len(active), "risksReviewedWithinWindow": reviewed, "risksNotReviewedWithinWindow": unreviewed,
                "risksWithFutureReviewDate": future, "inactiveRisks": len(risks) - len(active), "windowDays": WINDOW_DAYS},
        validation=validation,
        pass_reasons=[text],
        input_summary={"activeRisks": len(active), "risksReviewedWithinWindow": reviewed, key: pct},
        metadata={"transformationId": key, "vendor": VENDOR, "category": CATEGORY},
    )
