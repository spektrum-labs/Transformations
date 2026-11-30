import json
from datetime import datetime, timedelta


def extract_input(input_data):
    """Extract (data, validation) from either the enriched or the legacy input format."""
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for attempt in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), (dict, list)):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped or not isinstance(data, dict):
                break
    validation = {
        "status": "unknown",
        "errors": [],
        "warnings": ["Legacy input format - no schema validation performed"],
    }
    return data, validation


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    """Build the standard 5-section transformation response."""
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    response_metadata = {
        "evaluatedAt": datetime.utcnow().isoformat() + "Z",
        "schemaVersion": "2.0",
        "vendor": "Cisco Umbrella",
        "category": "Network Security",
    }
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


def as_list(data, item_key="items"):
    """Return the list of records regardless of how far the platform unwrapped the response.

    Token-Service walks response/result/apiResponse/Output/data before the transform runs,
    so a {"data": [...]} envelope can arrive already reduced to a bare list.
    """
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in (item_key, "items", "data", "records"):
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


CRITERIA_KEY = "maliciousDomainBlockRate"

# Umbrella tags each reporting category with a type; "security" marks the threat
# categories. Two security categories are advisory rather than confirmed-malicious
# and are commonly allowed on purpose, so counting them would understate a
# correctly configured environment.
ADVISORY_CATEGORIES = ("dynamicdns", "newlyseendomains")
MAX_LISTS_REPORTED = 10
MAX_LIST_NAME = 80


def normalise(value):
    return str(value or "").strip().lower().replace(" ", "").replace("-", "").replace("_", "")


def is_security_threat(category):
    """A category dict that counts toward the rate: security-type and not advisory."""
    return (isinstance(category, dict)
            and normalise(category.get("type")) == "security"
            and normalise(category.get("label")) not in ADVISORY_CATEGORIES)


def id_key(value):
    """Ids compare as text, so 72 and "72" match; a bool or missing id never does."""
    return None if value is None or isinstance(value, bool) else str(value)


def allow_list_entry(row, lists=None):
    """Return (entry, how): the customer policycategories entry that allow-listed this row.

    how is "id" or "label"; (None, None) means the row is not allow-listed. lists is
    (known_ids, allow_ids) from a successful destination-list read, else None. For each
    customer entry:
      - its id is an allow list's id: allow-listed ("id");
      - its id is a known list that is not an allow list (a block list, any other access):
        never allow-listed, whatever its label;
      - its id is not among the destination lists at all (ids that do not line up, or a list
        made after the read), or there is no read: the ENG-1410 rule, type customer and label
        "Allow List" ("label").
    An id match beats a label match when a row carries both.
    """
    known, allow = lists if lists is not None else (set(), set())
    by_label = None
    for entry in row.get("policycategories") or []:
        if not isinstance(entry, dict) or normalise(entry.get("type")) != "customer":
            continue
        key = id_key(entry.get("id"))
        if key is not None and key in allow:
            return entry, "id"
        if key is not None and key in known:
            continue
        if by_label is None and normalise(entry.get("label")) == "allowlist":
            by_label = entry
    return (by_label, "label") if by_label is not None else (None, None)


def is_allow_listed(row, lists=None):
    """An activity row the customer's own allow list let through."""
    return allow_list_entry(row, lists)[0] is not None


def list_name(entry):
    """An allow list's label as a short single line: it is a vendor string with no bound."""
    name = " ".join(str(entry.get("label") or "").split())
    return name[:MAX_LIST_NAME] if name else "unnamed list"


def read_truncated(container, key, body):
    """True when the read stored under key was cut short.

    A read's own paginationStats marker wins over the shared top-level flag, which any
    paged step in the workflow can set, so a truncated destination-list read does not
    discard a complete activity read.
    """
    stats = container.get("paginationStats")
    stats = stats.get(key) if isinstance(stats, dict) else None
    if isinstance(stats, dict) and isinstance(stats.get("paginationTruncated"), bool):
        flag = stats["paginationTruncated"]
    else:
        flag = container.get("paginationTruncated") is True
    return flag or (isinstance(body, dict) and body.get("paginationTruncated") is True)


def allow_list_ids(container):
    """Return (lists, reason): lists is (known_ids, allow_ids) from the destination-list read.

    known_ids is every list id, whatever its access; allow_ids those whose access is
    "allow". lists is None, with a reason, when the read is missing, failed, truncated or
    not recognisable; an empty read gives two empty sets (every id is then unknown).
    """
    lists = container.get("destinationLists")
    if lists is None:
        return None, "no destination-list read was returned"
    if isinstance(lists, dict) and lists.get("stepError"):
        detail = lists.get("errorSummary") or "the step failed"
        status = lists.get("statusCode")
        return None, "the destination-list read failed (%s%s)" % (
            detail, ", HTTP %s" % status if status else "")
    if read_truncated(container, "destinationLists", lists):
        return None, "the destination-list read was truncated, so the list is incomplete"
    rows = lists.get("data") if isinstance(lists, dict) else lists
    if not isinstance(rows, list):
        return None, "the destination-list read was not in a recognised shape"
    usable = [r for r in rows if isinstance(r, dict) and "id" in r and "access" in r]
    if rows and not usable:
        return None, "the destination-list read was not in a recognised shape"
    known = set(id_key(r.get("id")) for r in usable if id_key(r.get("id")) is not None)
    allow = set(id_key(r.get("id")) for r in usable
                if normalise(r.get("access")) == "allow" and id_key(r.get("id")) is not None)
    return (known, allow), None


def activity_rows(container):
    """Return (rows, reason). rows is None when the allow-list data cannot be trusted.

    Anything short of a complete, recognisable list of allowed-request rows means no
    exclusion is applied, which is the stricter result.
    """
    activity = container.get("allowedThreatActivity")
    if activity is None:
        return None, "no allowed-request activity was returned"
    if isinstance(activity, dict) and activity.get("stepError"):
        detail = activity.get("errorSummary") or "the step failed"
        status = activity.get("statusCode")
        return None, "the allowed-request activity read failed (%s%s)" % (
            detail, ", HTTP %s" % status if status else "")
    if read_truncated(container, "allowedThreatActivity", activity):
        return None, "the allowed-request activity was truncated, so the list is incomplete"
    rows = activity
    if isinstance(activity, dict):
        rows = activity.get("data")
    if not isinstance(rows, list):
        return None, "the allowed-request activity was not in a recognised shape"
    return [r for r in rows if isinstance(r, dict)], None


def category_key(category):
    """One key for a category on both sides: its id when it has one, else its label."""
    if category.get("id") is not None:
        return "id:%s" % category.get("id")
    return "label:%s" % normalise(category.get("label"))


def activity_row_key(row):
    """Stable identity of one request, so a row served twice by offset paging counts once."""
    identities = row.get("identities")
    first = identities[0] if isinstance(identities, list) and identities else None
    first = first.get("id") if isinstance(first, dict) else first
    fields = [row.get("timestamp"), row.get("domain"), row.get("querytype"), first]
    if all(f is None for f in fields):
        fields = row
    return json.dumps(fields, sort_keys=True, default=str)


def allow_list_exclusions(container, threat_rows):
    """Allow-listed allowed requests to leave out of each threat category.

    Takes the merged input and the summary's threat rows; returns (exclusions, reason,
    rule, by_list), with exclusions aligned to threat_rows. A reason means the activity
    could not be trusted and every exclusion is 0, the stricter result. rule says how an
    allow list was recognised (a sentence for additionalFindings) and by_list maps each
    allow list's name to the number of requests it let through that were excluded. Names
    only, never domains: a domain can be an internal host or a partner.

    Only rows with verdict "allowed" count, each request once. A category's exclusion is
    capped by the summary's allowed requests and by what the visible, non-allow-listed
    allowed rows leave over, so a miss this function can see is never absorbed.
    """
    rows, reason = activity_rows(container)
    exclusions = [0] * len(threat_rows)
    if rows is None:
        return exclusions, reason, None, {}
    lists, ids_reason = allow_list_ids(container)
    listed, nonlisted, seen, names = {}, {}, set(), {}
    matched = {"id": 0, "label": 0}
    for row in rows:
        if normalise(row.get("verdict")) != "allowed":
            continue
        row_key = activity_row_key(row)
        if row_key in seen:
            continue
        seen.add(row_key)
        entry, how = allow_list_entry(row, lists)
        counts = listed if entry is not None else nonlisted
        categories = [c for c in row.get("categories") or [] if is_security_threat(c)]
        if entry is not None and categories:
            matched[how] = matched[how] + 1
        for category in categories:
            key = category_key(category)
            counts[key] = counts.get(key, 0) + 1
            if entry is not None:
                names.setdefault(key, []).append(list_name(entry))
    if lists is None:
        rule = ("Allow-list rule: the list named \"Allow List\" only, because %s." % ids_reason)
    else:
        rule = ("Allow-list rule: destination-list ids (%d of %d list(s) read allow); "
                "%d allowed request(s) matched by list id, %d by the label \"Allow List\" "
                "because their list id is not among the destination lists."
                % (len(lists[1]), len(lists[0]), matched["id"], matched["label"]))
    by_list = {}
    for index, row in enumerate(threat_rows):
        summary = row.get("summary") or {}
        requests = summary.get("requests") or 0
        misses = max(requests - (summary.get("requestsblocked") or 0), 0)
        allowed = summary.get("requestsallowed")
        try:
            allowed = min(int(allowed), misses) if isinstance(allowed, (int, float)) and not isinstance(allowed, bool) else misses
        except (ValueError, OverflowError):  # NaN or infinity: no usable cap, not a failed check
            allowed = misses
        key = category_key(row.get("category") or {})
        room = max(allowed - nonlisted.get(key, 0), 0)
        exclusions[index] = min(listed.get(key, 0), room)
        # the first n listed rows of this category are the ones excluded
        for name in names.get(key, [])[:exclusions[index]]:
            by_list[name] = by_list.get(name, 0) + 1
    return exclusions, None, rule, by_list


def transform(input):
    try:
        if isinstance(input, (str, bytes)):
            input = json.loads(input)
        data, validation = extract_input(input)

        # Two shapes: the bare category summary (Cisco Secure Access, and Umbrella before
        # the allow-list step), or the workflow's merged {categorySummary, allowedThreatActivity}.
        merged = isinstance(data, dict) and "categorySummary" in data
        container = data
        if merged:
            data = data.get("categorySummary")
        rows = as_list(data)
        rows = [r for r in rows if isinstance(r, dict)]

        threat_rows, advisory_rows = [], []
        for row in rows:
            category = row.get("category") or {}
            if not isinstance(category, dict):
                continue
            if normalise(category.get("type")) != "security":
                continue
            if normalise(category.get("label")) in ADVISORY_CATEGORIES:
                advisory_rows.append(row)
            else:
                threat_rows.append(row)

        exclusions, allow_reason, allow_rule, excluded_by_list = (
            allow_list_exclusions(container, threat_rows) if merged
            else ([0] * len(threat_rows), None, None, {}))
        requests = 0
        blocked = 0
        excluded = 0
        breakdown = []
        for row, listed in zip(threat_rows, exclusions):
            summary = row.get("summary") or {}
            row_requests = summary.get("requests") or 0
            row_blocked = summary.get("requestsblocked") or 0
            requests += row_requests
            blocked += row_blocked
            excluded += listed
            item = {
                "category": (row.get("category") or {}).get("label"),
                "requests": row_requests,
                "blocked": row_blocked,
            }
            if merged:
                item["allowListed"] = listed
            breakdown.append(item)

        # Allow-listed requests leave the ratio entirely: neither a block nor a miss.
        evaluated = requests - excluded
        rate = round(blocked / evaluated * 100, 2) if evaluated else 0.0

        result = {
            CRITERIA_KEY: rate,
            "threatRequests": requests,
            "threatRequestsBlocked": blocked,
            "threatRequestsAllowed": requests - blocked,
            "threatCategoriesEvaluated": len(threat_rows),
            "advisoryCategoriesExcluded": len(advisory_rows),
            "categoryBreakdown": breakdown,
        }
        if merged:
            result["threatRequestsAllowListed"] = excluded
            result["threatRequestsEvaluated"] = evaluated

        pass_reasons, fail_reasons, recommendations = [], [], []
        listed_note = (
            " %d request(s) to domains on the customer's own Allow List were not counted."
            % excluded) if excluded else ""
        if not threat_rows:
            fail_reasons.append(
                "No security-type categories were present in the DNS category summary, so the "
                "malicious-domain block rate could not be computed. This usually means the "
                "request limit truncated the category list before the low-volume threat "
                "categories were reached.")
            recommendations.append(
                "Confirm the summaries-by-category request uses a large enough limit to "
                "include security-type categories.")
        elif evaluated == 0:
            pass_reasons.append(
                "No DNS requests to malicious categories were observed in the reporting "
                "window across %d threat category/categories.%s"
                % (len(threat_rows), listed_note))
            result[CRITERIA_KEY] = 100.0
        elif blocked >= evaluated:
            pass_reasons.append(
                "All %d DNS request(s) to malicious categories were blocked (100%%) across "
                "%d threat category/categories.%s"
                % (evaluated, len(threat_rows), listed_note))
        else:
            leaked = [b for b in breakdown
                      if b["requests"] - b.get("allowListed", 0) > b["blocked"]]
            fail_reasons.append(
                "%d of %d DNS request(s) to malicious categories were blocked (%.2f%%); "
                "%d request(s) to known-malicious destinations were allowed through.%s"
                % (blocked, evaluated, rate, evaluated - blocked, listed_note))
            for item in leaked[:5]:
                fail_reasons.append(
                    "%s: %d request(s), %d blocked"
                    % (item["category"], item["requests"], item["blocked"])
                    + (", %d allow-listed" % item["allowListed"] if merged else ""))
            recommendations.append(
                "Review the Umbrella policy for the categories above so all confirmed-malicious "
                "traffic is blocked rather than allowed.")

        findings = []
        for row in advisory_rows:
            summary = row.get("summary") or {}
            findings.append(
                "Advisory category '%s' excluded from the rate: %s request(s), %s blocked."
                % ((row.get("category") or {}).get("label"),
                   summary.get("requests"), summary.get("requestsblocked")))
        if merged and allow_reason:
            findings.append("allow-list exclusion not applied: %s." % allow_reason)
        elif merged and excluded:
            findings.append(
                "%d request(s) to domains on the customer's own Allow List were not counted: "
                "they are left out of both the blocked count and the total the rate is "
                "calculated over." % excluded)
            for item in breakdown:
                if item["allowListed"]:
                    findings.append("Not counted, on the customer's Allow List, '%s': %d request(s)." % (item["category"], item["allowListed"]))
        if merged and allow_rule:
            findings.append(allow_rule)
        ranked = sorted(excluded_by_list.items(), key=lambda pair: (-pair[1], pair[0]))
        for name, count in ranked[:MAX_LISTS_REPORTED]:
            findings.append(
                "%d allowed request(s) excluded, matched by allow list '%s'." % (count, name))
        if len(ranked) > MAX_LISTS_REPORTED:
            rest = ranked[MAX_LISTS_REPORTED:]
            findings.append(
                "%d more allow list(s) not shown: %d allowed request(s) excluded."
                % (len(rest), sum(count for _, count in rest)))

        return create_response(
            result=result, validation=validation,
            pass_reasons=pass_reasons, fail_reasons=fail_reasons,
            recommendations=recommendations,
            input_summary={"threatRequests": requests, "threatRequestsBlocked": blocked},
            additional_findings=findings,
            metadata={"transformationId": CRITERIA_KEY})
    except Exception as e:
        return create_response(
            result={CRITERIA_KEY: 0.0}, transformation_errors=[str(e)],
            fail_reasons=["Transformation error: %s" % e],
            metadata={"transformationId": CRITERIA_KEY})
