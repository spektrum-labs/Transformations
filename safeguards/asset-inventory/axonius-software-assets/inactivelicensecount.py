# inactivelicensecount.py - Axonius Software Assets (Asset Inventory)
#
# inactiveLicenseCount - licence records Axonius marks not active.
#
# Reads (POST /api/v2/assets/licenses/count): records with is_active_license == true and == false, plus an optional list
# read (guidance only, first 10 names). The value is the inactive count. Not evaluated when no record has a known status
# (active + inactive == 0: an unknown AQL field counts 0 silently, so a bare 0 would not prove anything) or a count is
# missing. The per-title 'unused seats' figure on software records is not used: no software title in the reference
# instance carries a licence quantity.
#
# Read-only. Counts come from the Axonius API itself (a count is the vendor's own total, so nothing is paged
# and nothing is counted from a first page). List reads are guidance for the wording only.

MIN_EVIDENCE_PERCENT = 50  # share of all licence records that must carry a known status, or the check is not evaluated


def transform(input):

    import json
    from datetime import datetime, timezone

    key = "inactiveLicenseCount"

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
        total = count_of(data.get("licenseTotal"))
        active = count_of(data.get("activeLicenses"))
        inactive = count_of(data.get("inactiveLicenses"))
        if total is None or active is None or inactive is None:
            return not_evaluated("The licence counts were not read")
        extra = {"licenseRecords": total, "activeLicenses": active}
        if active + inactive == 0 or active + inactive > total:
            return not_evaluated("No licence record has a known active status, or the counts contradict each other", extra)
        evidence_percent = pct(active + inactive, total)
        extra["evidencePercent"] = evidence_percent
        extra["minimumEvidencePercent"] = MIN_EVIDENCE_PERCENT
        evidence_text = "%d of %d licence records carry a known status" % (active + inactive, total)
        if (active + inactive) * 100 < MIN_EVIDENCE_PERCENT * total:
            return not_evaluated("Only %s (%s%%), below the %d%% needed, so licence status is too sparse to measure this" % (evidence_text, evidence_percent, MIN_EVIDENCE_PERCENT), extra)
        summary = {"licenceRecords": total, "activeLicenses": active, "inactiveLicenses": inactive,
                   "recordsWithoutStatus": total - active - inactive}
        findings = ["Licence records: %d; active: %d; inactive: %d; no status: %d" % (total, active, inactive, total - active - inactive)]
        if inactive == 0:
            return respond(0, extra, ["All %d licence records with a known status are active (%s)" % (active + inactive, evidence_text)], [], summary, [], findings)
        names = names_from(listed(data.get("inactiveLicensesList")), "specific_data.data.license_name")
        if len(names) == 0:
            names = names_from(listed(data.get("inactiveLicensesList")), "specific_data.data.name")
        if len(names) > 0:
            findings.append("Inactive licence records (first %d of %d): %s" % (len(names), inactive, ", ".join(names)))
        return respond(inactive, extra, [], ["%d of %d licence records with a known status (%s%%) are not active (%s)%s" % (inactive, active + inactive, pct(inactive, active + inactive), evidence_text, tail(names, inactive))], summary, [], findings,
                       ["Renew or replace the inactive licence records listed (Axonius Licenses list, Is Active License = false), or remove records for licences you no longer hold."])
    except Exception:
        return not_evaluated("The licence read could not be evaluated")
