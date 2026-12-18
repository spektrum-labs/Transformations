# excessivewritepermissionextensionscount.py - Axonius Software Assets (Asset Inventory)
#
# excessiveWritePermissionExtensionsCount - application extensions holding a write-class permission.
#
# Reads (POST /api/v2/assets/extensions/count): all extensions (OAuth apps, keys and plugins granted into connected
# applications), those listing any permission by name (control), and those with at least one write-class permission.
# An optional list read (guidance only, first 10 extensions with their permission names) names some of them and which
# write permission each holds.
# Write-class is Spektrum's own rule on the permission name (write, '.Manage' or ':manage', fullcontrol, full_access,
# a send scope, Gmail modify or full-access, Drive full-access). Known under-counts: GitHub repo and admin:org, and Google
# admin.directory.user are write-capable but not named by the rule. Axonius's own 'excessive' flag is not populated for these extension
# types, so write-class stands in for it. Not evaluated when no extension was discovered, none lists a permission, or the
# counts contradict each other.
#
# Evidence bar: when fewer than MIN_EVIDENCE_PERCENT (50) percent of the extensions list a permission by name, the check is not evaluated
# (None plus the reason) instead of passing on a sliver; the share is returned as evidencePercent / minimumEvidencePercent.
#
# Read-only. Counts come from the Axonius API itself (a count is the vendor's own total, so nothing is paged
# and nothing is counted from a first page). List reads are guidance for the wording only.

MIN_EVIDENCE_PERCENT = 50  # share of the inventory that must carry the field the check reads, or the check is not evaluated


# The definition's count query regex (excessiveWritePermissionExtensionsCount), kept identical.
WRITE_CLASS_PATTERN = r"write|\.manage(\.|$)|:manage|fullcontrol|full_access|\.send|gmail\.modify|mail\.google\.com|auth/drive$"


def transform(input):

    import json
    import re
    from datetime import datetime, timezone

    key = "excessiveWritePermissionExtensionsCount"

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

    def is_write(name):
        # Spektrum's own write-class rule on a permission name: the same regex, character for character, as the
        # count query in the definition, so the guidance names and the count can never disagree.
        return re.search(WRITE_CLASS_PATTERN, name, re.IGNORECASE) is not None

    def ext_names(rows):
        # "extension (write permission, write permission)" for the first extensions of the guidance read.
        out = []
        if rows is None:
            return out
        for row in rows:
            name = first_text(row.get("specific_data.data.name"))
            if not name:
                continue
            perms = row.get("specific_data.data.permissions.name")
            if isinstance(perms, str):
                perms = [perms]
            hits = []
            if isinstance(perms, list):
                for perm in perms:
                    if isinstance(perm, str) and is_write(perm) and perm not in hits:
                        hits.append(perm[:60])
            label = name[:60]
            if len(hits) > 0:
                label = label + " (" + ", ".join(hits[:3]) + ")"
            out.append(label)
        return out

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
            return not_evaluated("Response is not the Extension inventory read")
        control = count_of(data.get("extensionTotal"))
        subject = count_of(data.get("writeExtensions"))
        registry = count_of(data.get("extensionsWithPermissions"))
        if control is None or subject is None or registry is None:
            return not_evaluated("The counts were not read")
        extra = {"extensionTotal": control}
        extra["extensionsWithPermissions"] = registry
        if control == 0 or subject > registry or registry > control:
            return not_evaluated("Extension inventory is empty or the counts contradict each other", extra)
        if registry == 0:
            return not_evaluated("No extension lists a permission by name, so the write-permission count cannot be measured", extra)
        evidence_percent = pct(registry, control)
        extra["evidencePercent"] = evidence_percent
        extra["minimumEvidencePercent"] = MIN_EVIDENCE_PERCENT
        evidence_text = "%d of %d extensions list a permission by name" % (registry, control)
        if registry * 100 < MIN_EVIDENCE_PERCENT * control:
            return not_evaluated("Only %s (%s%%), below the %d%% needed, so permission data is too sparse to measure this" % (evidence_text, evidence_percent, MIN_EVIDENCE_PERCENT), extra)
        summary = {"extensions": control, "extensionsWithWritePermission": subject, "extensionsListingPermissions": registry}
        if subject == 0:
            return respond(0, extra, ["No discovered extension holds a write-class permission (%s)" % evidence_text], [], summary, [],
                           ["Extension inventory: %d; flagged: 0" % control])
        names = ext_names(listed(data.get("writeExtensionsList")))
        findings = ["Extension inventory: %d; flagged: %d (%s%%)" % (control, subject, pct(subject, control))]
        if len(names) > 0:
            findings.append("Extensions with a write-class permission (first %d of %d): %s" % (len(names), subject, ", ".join(names)))
        else:
            findings.append("Extensions with a write-class permission: the list read was not available, so the count stands without names")
        fail = "%d of %d extensions hold a write-class permission (%s%%; %s)%s" % (subject, control, pct(subject, control), evidence_text, tail(names, subject))
        return respond(subject, extra, [], [fail], summary, [], findings,
                       ["Open each listed extension in the Axonius Extensions list, check which write permission it holds, and revoke the grant or reduce it to a read-only scope where the application does not need to change data."])
    except Exception:
        return not_evaluated("The read could not be evaluated")
