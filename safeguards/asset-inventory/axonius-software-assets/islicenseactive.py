# islicenseactive.py - Axonius Software Assets (Asset Inventory)
#
# isLicenseActive - True when the licence records Axonius marks active meet the bar.
#
# Reads (POST /api/v2/assets/licenses/count): records with is_active_license == true and == false. An optional list
# read (guidance only, first 10 names) names inactive records. True when active / (active + inactive) is at least
# LICENSE_ACTIVE_MIN_PERCENT. Records with no status are not counted either way.
# Evidence bar: the total licence count is read too, and when fewer than MIN_EVIDENCE_PERCENT (50) percent of all records
# carry a known status the check is not evaluated (None plus the reason) instead of passing on a sliver.
# Not evaluated when no record has a known status or a count is missing.
#
# Read-only. Counts come from the Axonius API itself (a count is the vendor's own total, so nothing is paged
# and nothing is counted from a first page). List reads are guidance for the wording only.

LICENSE_ACTIVE_MIN_PERCENT = 90  # share of licence records with a known status that must be active
MIN_EVIDENCE_PERCENT = 50  # share of all licence records that must carry a known status, or the check is not evaluated


def transform(input):

    import json
    from datetime import datetime, timezone

    key = "isLicenseActive"

    def as_dict(value):
        if isinstance(value, dict):
            return value
        return {}

    def count_of(node):
        # One Axonius count answer: {"value": <int>}. Anything else (an error body, a rate-limit body, a
        # string, a missing step) is not a count.
        for depth in range(4):
            if not isinstance(node, dict):
                return None
            if "value" in node:
                value = node.get("value")
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    return None
                return value
            moved = False
            for wrapper in ["apiResponse", "response", "result", "data"]:
                if isinstance(node.get(wrapper), dict):
                    node = node[wrapper]
                    moved = True
                    break
            if not moved:
                return None
        return None

    def why_not_read(node):
        # Why a required count is unusable, for the not-evaluated reason: the recorded step failure when the step
        # failed (continueOnError), otherwise what the answer was.
        inner = node
        if isinstance(node, dict) and isinstance(node.get("apiResponse"), dict):
            inner = node["apiResponse"]
        if isinstance(inner, dict) and inner.get("stepError") is True:
            code = inner.get("statusCode")
            if isinstance(code, int) and not isinstance(code, bool):
                return "HTTP %d" % code
            return "the call failed"
        if node is None:
            return "no answer"
        return "not a count"

    def pct(part, whole):
        return round(part * 100.0 / whole, 1)

    def first_text(value):
        # An Axonius field comes back as a string or as a list of strings (one per source adapter).
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, list):
            for item in value:
                if isinstance(item, str) and item.strip():
                    return item.strip()
        return ""

    def listed(node):
        # GUIDANCE ONLY. The first rows of an optional list read ({"assets": [...]}); None when the read is absent or
        # is not a list read. Nothing here ever feeds a value, a pass or a fail.
        for depth in range(4):
            if not isinstance(node, dict):
                return None
            if isinstance(node.get("assets"), list):
                rows = []
                for row in node["assets"]:
                    if isinstance(row, dict):
                        rows.append(row)
                return rows[:10]
            moved = False
            for wrapper in ["apiResponse", "response", "result", "data"]:
                if isinstance(node.get(wrapper), dict):
                    node = node[wrapper]
                    moved = True
                    break
            if not moved:
                return None
        return None

    def names_from(rows, field):
        names = []
        if rows is None:
            return names
        for row in rows:
            text = first_text(row.get(field))
            if text and text[:80] not in names:
                names.append(text[:80])
        return names

    def tail(names, count):
        # ": a, b, c and N more" (nothing when the guidance read gave no names).
        if len(names) == 0:
            return ""
        text = ": " + ", ".join(names)
        if count > len(names):
            text = text + " and %d more" % (count - len(names))
        return text

    def respond(value, extra, passes, fails, summary, errors, findings, recs=None):
        body = {key: None if errors else value}
        for name in extra:
            body[name] = extra[name]
        return {
            "transformedResponse": body,
            "additionalInfo": {
                "dataCollection": {"status": "error" if errors else "success", "errors": errors},
                "validation": {"status": "unknown", "errors": [], "warnings": []},
                "transformation": {"status": "success", "errors": [], "inputSummary": summary},
                "evaluation": {"passReasons": passes, "failReasons": fails,
                               "recommendations": recs or [], "additionalFindings": findings},
                "metadata": {"evaluatedAt": datetime.now(timezone.utc).isoformat(), "schemaVersion": "1.0",
                             "transformationId": key, "vendor": "Axonius",
                             "product": "Axonius Software Assets", "category": "Asset Inventory"},
            },
        }

    def not_evaluated(reason, extra=None, summary=None, findings=None):
        return respond(None, extra or {}, [], [reason], summary or {}, [reason], findings or [])

    def load(raw):
        data = raw
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        if isinstance(data, str):
            data = json.loads(data) if data.strip() else None
        for depth in range(3):
            if isinstance(data, dict) and "validation" in data and isinstance(data.get("data"), dict):
                data = data["data"]
            else:
                break
        return data

    try:
        data = load(input)
        if not isinstance(data, dict):
            return not_evaluated("Response is not the licence read")
        active = count_of(data.get("activeLicenses"))
        inactive = count_of(data.get("inactiveLicenses"))
        if active is None or inactive is None:
            return not_evaluated("The licence counts were not read")
        total = count_of(data.get("licenseTotal"))
        if total is None:
            return not_evaluated("The total licence count was not read")
        known = active + inactive
        extra = {"minimumPercent": LICENSE_ACTIVE_MIN_PERCENT, "activeLicenses": active, "inactiveLicenses": inactive,
                 "licenseTotal": total, "minimumEvidencePercent": MIN_EVIDENCE_PERCENT}
        if known > total:
            return not_evaluated("The licence counts contradict each other", extra)
        if known == 0:
            return not_evaluated("No licence record has a known active status", extra)
        evidence_percent = pct(known, total)
        extra["evidencePercent"] = evidence_percent
        evidence_text = "%d of %d licence records carry a known status" % (known, total)
        if known * 100 < MIN_EVIDENCE_PERCENT * total:
            return not_evaluated("Only %s (%s%%), below the %d%% needed, so licence status is too sparse to measure this" % (evidence_text, evidence_percent, MIN_EVIDENCE_PERCENT), extra)
        percent = pct(active, known)
        extra["activePercent"] = percent
        summary = {"licenceRecords": total, "licenceRecordsWithStatus": known, "activeLicenses": active, "inactiveLicenses": inactive, "activePercent": percent,
                   "minimumPercent": LICENSE_ACTIVE_MIN_PERCENT}
        names = names_from(listed(data.get("inactiveLicensesList")), "specific_data.data.license_name")
        if len(names) == 0:
            names = names_from(listed(data.get("inactiveLicensesList")), "specific_data.data.name")
        findings = ["Licence records with a known status: %d; active: %d; inactive: %d" % (known, active, inactive)]
        if inactive > 0 and len(names) > 0:
            findings.append("Inactive licence records (first %d of %d): %s" % (len(names), inactive, ", ".join(names)))
        if active * 100 >= LICENSE_ACTIVE_MIN_PERCENT * known:
            return respond(True, extra, ["%d of %d licence records are active (%s%%), at or above the %d%% bar (%s)%s" % (active, known, percent, LICENSE_ACTIVE_MIN_PERCENT, evidence_text, ("; inactive" + tail(names, inactive)) if inactive > 0 else "")], [], summary, [], findings)
        need = (LICENSE_ACTIVE_MIN_PERCENT * known + 99) // 100 - active
        return respond(False, extra, [], ["Only %d of %d licence records are active (%s%%), below the %d%% bar (%s); %d are inactive and %d more must be active to reach the bar%s" % (
            active, known, percent, LICENSE_ACTIVE_MIN_PERCENT, evidence_text, inactive, need, tail(names, inactive))], summary, [], findings,
                       ["Renew or replace the inactive licence records listed (Axonius Licenses list, Is Active License = false), or remove records for licences you no longer hold."])
    except Exception:
        return not_evaluated("The licence read could not be evaluated")
