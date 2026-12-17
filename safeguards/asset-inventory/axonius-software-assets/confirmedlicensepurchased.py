# confirmedlicensepurchased.py - Axonius Software Assets (Asset Inventory)
#
# confirmedLicensePurchased - True when the Axonius contract is current.
#
# Read: GET /api/settings/meta/about -> data.attributes["Contract Expiry Date"] (YYYY-MM-DD).
# True only when that date is today or later. A past date is False (the contract has lapsed). A missing or
# unreadable date, an error body or any other shape is not evaluated: a successful sign-in alone is not licence
# evidence, and the version string is not either.
#
# Read-only. Counts come from the Axonius API itself (a count is the vendor's own total, so nothing is paged
# and nothing is counted from a first page). List reads are guidance for the wording only.

def transform(input):

    import json
    from datetime import datetime, timezone

    key = "confirmedLicensePurchased"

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
            return not_evaluated("Response is not the Axonius about answer")
        attributes = as_dict(data.get("attributes"))
        if not attributes:
            attributes = as_dict(as_dict(data.get("data")).get("attributes"))
        if not attributes:
            return not_evaluated("Response carries no instance attributes, so the contract date was not read")
        text = attributes.get("Contract Expiry Date")
        if text is None:
            text = attributes.get("contract_expiry_date")
        if not isinstance(text, str) or not text.strip():
            return not_evaluated("The about answer carries no Contract Expiry Date, so the contract cannot be confirmed")
        try:
            expiry = datetime.fromisoformat(text.strip()[:10]).date()
        except Exception:
            return not_evaluated("The Contract Expiry Date is not a readable date")
        today = datetime.now(timezone.utc).date()
        days = (expiry - today).days
        date_text = text.strip()[:10]
        extra = {"contractExpiryDate": date_text, "daysRemaining": days}
        summary = {"contractExpiryDate": date_text, "daysRemaining": days}
        if days >= 0:
            return respond(True, extra, ["The Axonius contract runs to %s (%d days left)" % (date_text, days)], [], summary, [],
                           ["Contract Expiry Date %s, %d day(s) remaining" % (date_text, days)])
        return respond(False, extra, [], ["The Axonius contract expired on %s (%d day(s) ago)" % (date_text, 0 - days)], summary, [],
                       ["Contract Expiry Date %s, %d day(s) ago" % (date_text, 0 - days)],
                       ["Renew the Axonius contract with your Axonius account team; the instance's About information shows the Contract Expiry Date it reads."])
    except Exception:
        return not_evaluated("The about answer could not be read")
