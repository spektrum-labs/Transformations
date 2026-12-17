# shadowsaasappscount.py - Axonius Software Assets (Asset Inventory)
#
# shadowSaaSAppsCount - discovered SaaS applications that are unmanaged and not approved.
#
# Reads (POST /api/v2/assets/discovered_saas_applications/count): all discovered applications, and those that are not
# managed (Axonius's own 'not is_managed == true' filter) and not marked Approved. An optional list read (guidance only,
# first 10 names) names some of them. Not evaluated when the SaaS module holds no discovered application (a 0 there would
# be an empty module, not a clean estate) or the counts contradict each other.
#
# Read-only. Counts come from the Axonius API itself (a count is the vendor's own total, so nothing is paged
# and nothing is counted from a first page). List reads are guidance for the wording only.

def transform(input):

    import json
    from datetime import datetime, timezone

    key = "shadowSaaSAppsCount"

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
            return not_evaluated("Response is not the Discovered SaaS applications read")
        control = count_of(data.get("discoveredApps"))
        subject = count_of(data.get("shadowApps"))
        if control is None or subject is None:
            return not_evaluated("The counts were not read")
        extra = {"discoveredApps": control}
        if control == 0 or subject > control:
            return not_evaluated("Discovered SaaS applications is empty or the counts contradict each other", extra)
        summary = {"discoveredApplications": control, "shadowApplications": subject}
        if subject == 0:
            return respond(0, extra, ["Every discovered SaaS application is managed or approved (checked %d)" % control], [], summary, [],
                           ["Discovered SaaS applications: %d; flagged: 0" % control])
        names = names_from(listed(data.get("shadowAppsList")), "specific_data.data.name")
        findings = ["Discovered SaaS applications: %d; flagged: %d (%s%%)" % (control, subject, pct(subject, control))]
        if len(names) > 0:
            findings.append("Shadow SaaS applications (first %d of %d): %s" % (len(names), subject, ", ".join(names)))
        else:
            findings.append("Shadow SaaS applications: the list read was not available, so the count stands without names")
        fail = "%d of %d discovered SaaS applications are unmanaged and not approved (%s%%)%s" % (subject, control, pct(subject, control), tail(names, subject))
        return respond(subject, extra, [], [fail], summary, [], findings,
                       ["In Axonius, open the Discovered SaaS applications list and review each shadow application: connect the ones the business uses (so they show as managed) and set their approval status to Approved; block and offboard the rest."])
    except Exception:
        return not_evaluated("The read could not be evaluated")
