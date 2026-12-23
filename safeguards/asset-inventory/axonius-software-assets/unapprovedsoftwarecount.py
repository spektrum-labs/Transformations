# unapprovedsoftwarecount.py - Axonius Software Assets (Asset Inventory)
#
# unapprovedSoftwareCount - software titles marked Not Approved in the Software Registry.
#
# Reads (POST /api/v2/assets/software/count): all software titles, titles carrying any approval status, and titles with
# approval_status == "Not Approved". Not evaluated when the registry is not in use (no title carries a status: a 0
# would mean nobody triaged anything), when the software module is empty, or when the counts contradict each other.
#
# Evidence bar: when fewer than MIN_EVIDENCE_PERCENT (50) percent of the titles carry an approval status, the check is not evaluated
# (None plus the reason) instead of passing on a sliver; the share is returned as evidencePercent / minimumEvidencePercent.
#
# Read-only. Counts come from the Axonius API itself (a count is the vendor's own total, so nothing is paged
# and nothing is counted from a first page). List reads are guidance for the wording only.

MIN_EVIDENCE_PERCENT = 50  # share of the inventory that must carry the field the check reads, or the check is not evaluated


def transform(input):

    import json
    from datetime import datetime, timezone

    key = "unapprovedSoftwareCount"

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
            if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
                return "HTTP %d" % code
            return "the call failed"
        if node is None:
            return "no answer"
        return "not a count"

    software_fix = "Connect an adapter that reports installed software (for example an endpoint management or EDR tool) in Axonius; this check runs once software titles are reported."
    registry_fix = "Set an approval status on the software titles you have reviewed in the Axonius Software Registry; this check is measured once %s of your titles have one." % ("at least half" if MIN_EVIDENCE_PERCENT == 50 else "at least %d%%" % MIN_EVIDENCE_PERCENT)

    url_fix = "Check the Axonius server URL is the instance address only (no /dashboard/... path) and that the API key and secret are valid"

    def fix_for(node, noun):
        # What the customer can do about an unreadable step: a rejected key or permission is theirs to fix, a busy or
        # failing vendor is worth a later run, a bad address is theirs; a step that never ran, or an error body that
        # names no cause, gives nothing to act on.
        inner = node
        if isinstance(node, dict) and isinstance(node.get("apiResponse"), dict):
            inner = node["apiResponse"]
        if isinstance(inner, dict) and inner.get("stepError") is True:
            code = inner.get("statusCode")
            if isinstance(code, int) and not isinstance(code, bool):
                if code == 401:
                    return ["Check that the Axonius API key and secret are valid"]
                if code == 403:
                    return ["Check that the Axonius API key can query " + noun]
                if code == 408 or code == 429 or code >= 500:
                    return ["Run the check again later"]
                if code == 404 or code == 405 or (code >= 300 and code < 400):
                    return [url_fix]
                return []
            return ["Check that the Axonius server URL is reachable; if it is, run the check again later."]
        if node is None or isinstance(node, dict):
            return []
        return [url_fix]

    def unread(pairs, noun):
        # The reads that are not counts, named with why, and what to do about them.
        parts = []
        recs = []
        for pair in pairs:
            if count_of(pair[1]) is None:
                parts.append("%s (%s)" % (pair[0], why_not_read(pair[1])))
                for rec in fix_for(pair[1], noun):
                    if rec not in recs:
                        recs.append(rec)
        return ", ".join(parts), recs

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

    def not_evaluated(reason, extra=None, summary=None, findings=None, recs=None):
        return respond(None, extra or {}, [], [reason], summary or {}, [reason], findings or [], recs)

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
            return not_evaluated("Response is not the Software inventory read")
        control = count_of(data.get("softwareTotal"))
        subject = count_of(data.get("notApprovedSoftware"))
        registry = count_of(data.get("softwareWithStatus"))
        if control is None or subject is None or registry is None:
            why, fixes = unread([("all software titles", data.get("softwareTotal")), ("titles marked Not Approved", data.get("notApprovedSoftware")),
                                 ("titles with an approval status", data.get("softwareWithStatus"))], "software")
            return not_evaluated("The counts were not read: " + why, recs=fixes)
        extra = {"softwareTotal": control}
        extra["softwareWithStatus"] = registry
        if subject > registry or registry > control:
            return not_evaluated("Axonius returned counts that do not add up; no action is needed from you.", extra)
        if control == 0:
            return not_evaluated("Axonius has no software titles, so this cannot be counted", extra, recs=[software_fix])
        if registry == 0:
            return not_evaluated("Axonius read %d software titles but none has an approval status (Approved, Not Approved or Risk Accepted), so this cannot be counted yet. This is not a read error." % control, extra,
                                 recs=[registry_fix])
        evidence_percent = pct(registry, control)
        extra["evidencePercent"] = evidence_percent
        extra["minimumEvidencePercent"] = MIN_EVIDENCE_PERCENT
        evidence_text = "%d of %d titles carry an approval status" % (registry, control)
        if registry * 100 < MIN_EVIDENCE_PERCENT * control:
            return not_evaluated("Only %s (%s%%), below the %d%% needed, so the Software Registry is too sparsely used to measure this" % (evidence_text, evidence_percent, MIN_EVIDENCE_PERCENT), extra,
                                 recs=[registry_fix])
        summary = {"softwareTitles": control, "titlesNotApproved": subject, "titlesWithApprovalStatus": registry}
        if subject == 0:
            return respond(0, extra, ["No software title is marked Not Approved (%s)" % evidence_text], [], summary, [],
                           ["Software inventory: %d; flagged: 0" % control])
        names = []
        findings = ["Software inventory: %d; flagged: %d (%s%%)" % (control, subject, pct(subject, control))]
        if len(names) > 0:
            findings.append(" (first %d of %d): %s" % (len(names), subject, ", ".join(names)))
        fail = "%d of %d software titles are marked Not Approved (%s%%; %s)%s" % (subject, control, pct(subject, control), evidence_text, tail(names, subject))
        return respond(subject, extra, [], [fail], summary, [], findings,
                       ["Open the Axonius Software Registry, filter on Not Approved, and for each title either remove it from the devices that run it or change its status to Approved or Risk Accepted with a reason."])
    except Exception:
        return not_evaluated("The read could not be evaluated")
