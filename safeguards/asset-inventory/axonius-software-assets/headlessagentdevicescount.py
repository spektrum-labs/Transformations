# headlessagentdevicescount.py - Axonius Software Assets (Asset Inventory)
#
# headlessAgentDevicesCount - in-scope computers where the EPP/EDR agent is installed but absent from its console.
#
# Reads: GET /api/v2/adapters, one device count per EPP/EDR adapter (Axonius's 'Headless agent' coverage query:
# the agent shows in installed software but the tool's console has no record, where "has a record" uses Axonius's own
# per-adapter qualifier such as Onboarded, not decommissioned, or Agent type), and a control count of in-scope computers
# whose installed-software list carries ids at all (an unknown AQL field counts 0 silently, so a 0 here means the
# headless counts are not measured). Only adapters that are connected are
# summed: a vendor agent can sit on a computer without Axonius being connected to its console, which is not headless.
# A computer headless for two tools counts twice. Fail closed: a connected tool's count that was not read makes the
# whole check not evaluated (a missing count could hide headless computers), and the reason names every such tool and
# why. The per-tool reads are recorded, not fatal, in the workflow (continueOnError), so one tool's failed read reaches
# this transform and is named; a tool that is not connected is not used, so its failed read changes nothing.
#
# Read-only. Counts come from the Axonius API itself (a count is the vendor's own total, so nothing is paged
# and nothing is counted from a first page). List reads are guidance for the wording only.

HEADLESS_KEYS = {
    "crowd_strike_adapter": "headlessCrowdStrike",
    "cisco_amp_adapter": "headlessCiscoAmp",
    "defender_atp_adapter": "headlessDefenderAtp",
    "sentinelone_adapter": "headlessSentinelOne",
    "sophos_central_adapter": "headlessSophosCentral",
    "cylance_adapter": "headlessCylance",
    "paloalto_xdr_adapter": "headlessCortexXdr",
    "carbonblack_defense_adapter": "headlessCarbonBlack",
    "trendmicro_vision_one_adapter": "headlessTrendVisionOne",
    "epo_adapter": "headlessTrellixEpo",
}
EPP_ADAPTERS = [
    "crowd_strike_adapter",
    "cisco_amp_adapter",
    "defender_atp_adapter",
    "sentinelone_adapter",
    "sophos_central_adapter",
    "cylance_adapter",
    "paloalto_xdr_adapter",
    "carbonblack_defense_adapter",
    "trendmicro_vision_one_adapter",
    "epo_adapter",
]

TOOL_LABELS = {
    "crowd_strike_adapter": "CrowdStrike Falcon",
    "cisco_amp_adapter": "Cisco Secure Endpoint",
    "defender_atp_adapter": "Microsoft Defender for Endpoint",
    "sentinelone_adapter": "SentinelOne",
    "sophos_central_adapter": "Sophos Central",
    "cylance_adapter": "Cylance",
    "paloalto_xdr_adapter": "Cortex XDR",
    "carbonblack_defense_adapter": "Carbon Black",
    "trendmicro_vision_one_adapter": "Trend Vision One",
    "epo_adapter": "Trellix ePO",
}


def transform(input):

    import json
    from datetime import datetime, timezone

    key = "headlessAgentDevicesCount"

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

    def adapter_items(node):
        # The /api/v2/adapters answer: {"adapters": [...]} (or the bare list).
        for depth in range(4):
            if isinstance(node, list):
                return node
            if not isinstance(node, dict):
                return None
            if isinstance(node.get("adapters"), list):
                return node["adapters"]
            moved = False
            for wrapper in ["adapterList", "apiResponse", "response", "result", "data"]:
                if isinstance(node.get(wrapper), (dict, list)):
                    node = node[wrapper]
                    moved = True
                    break
            if not moved:
                return None
        return None

    def connected_epp(items):
        # EPP/EDR adapters with at least one connection whose last fetch succeeded.
        names = []
        seen = 0
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("plugin_name"), str):
                continue
            seen = seen + 1
            if item["plugin_name"] not in EPP_ADAPTERS:
                continue
            ok = as_dict(item.get("connections_count")).get("success_count")
            if isinstance(ok, int) and not isinstance(ok, bool) and ok >= 1:
                names.append(item["plugin_name"])
        if seen == 0:
            return None
        return sorted(set(names))

    def failing_epp(items):
        # EPP/EDR adapters that have connections but none that fetched successfully (guidance for the fail text).
        out = []
        for item in items:
            if not isinstance(item, dict) or item.get("plugin_name") not in EPP_ADAPTERS:
                continue
            counts = as_dict(item.get("connections_count"))
            ok = counts.get("success_count")
            bad = counts.get("error_count")
            if isinstance(bad, int) and not isinstance(bad, bool) and bad >= 1 and not (isinstance(ok, int) and not isinstance(ok, bool) and ok >= 1):
                out.append(TOOL_LABELS.get(item["plugin_name"], item["plugin_name"]) + " (" + str(bad) + " failed connection(s))")
        return sorted(out)

    def labels(names):
        out = []
        for name in names:
            out.append(TOOL_LABELS.get(name, name))
        return out

    connect_fix = "Connect your EPP/EDR tool on the Axonius Adapters page; this check runs once one is connected."
    device_fix = "Check that your device adapters are connected and fetching in Axonius."

    def adapter_problem(node):
        # Why the adapter list is unusable: the step failed (named with its status), or Axonius answered with
        # something that is not an adapter list (a web page from a wrong address, an error body).
        inner = node
        if isinstance(node, dict) and isinstance(node.get("apiResponse"), dict):
            inner = node["apiResponse"]
        if node is None or (isinstance(inner, dict) and inner.get("stepError") is True):
            return not_evaluated("The adapter list was not read (%s)" % why_not_read(node), recs=fix_for(node, "adapters"))
        return not_evaluated("Axonius returned something other than an adapter list", recs=[url_fix])

    def no_adapters():
        return not_evaluated("Axonius returned no adapters, so the EPP/EDR connection cannot be checked", recs=[connect_fix])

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
            return not_evaluated("Response is not the combined adapter and device read")
        items = adapter_items(data.get("adapterList"))
        if items is None:
            return adapter_problem(data.get("adapterList"))
        if len(items) == 0:
            return no_adapters()
        names = connected_epp(items)
        if names is None:
            return not_evaluated("Axonius returned something other than an adapter list", recs=[url_fix])
        if len(names) == 0:
            return not_evaluated("No EPP/EDR adapter is connected, so a headless agent cannot be defined", recs=[connect_fix])
        with_software = count_of(data.get("devicesWithSoftwareIds"))
        if with_software is None:
            return not_evaluated("The installed-software control count was not read (%s)" % why_not_read(data.get("devicesWithSoftwareIds")), {"connectedEppAdapters": names},
                                 recs=fix_for(data.get("devicesWithSoftwareIds"), "devices"))
        if with_software == 0:
            return not_evaluated("No in-scope computer lists installed software, so a headless agent cannot be found", {"connectedEppAdapters": names, "devicesWithSoftwareIds": 0},
                                 recs=[device_fix + " They must report installed software for this check to find a headless agent."])
        total = 0
        per_adapter = {}
        failed = []
        fixes = []
        for name in names:
            count = count_of(data.get(HEADLESS_KEYS[name]))
            if count is None:
                failed.append("%s (%s)" % (TOOL_LABELS.get(name, name), why_not_read(data.get(HEADLESS_KEYS[name]))))
                for rec in fix_for(data.get(HEADLESS_KEYS[name]), "devices"):
                    if rec not in fixes:
                        fixes.append(rec)
            else:
                per_adapter[name] = count
                total = total + count
        if len(failed) > 0:
            return not_evaluated("The headless-agent count was not read for %s, so headless computers cannot be ruled out" % ", ".join(failed),
                                 {"connectedEppAdapters": names}, recs=fixes)
        extra = {"connectedEppAdapters": names, "headlessByAdapter": per_adapter, "devicesWithSoftwareIds": with_software}
        summary = {"connectedEppAdapters": labels(names), "computersListingInstalledSoftware": with_software, "headlessTotal": total}
        breakdown = []
        for name in names:
            breakdown.append("%s %d" % (TOOL_LABELS.get(name, name), per_adapter[name]))
        findings = ["Headless computers per connected tool: " + ", ".join(breakdown),
                    "Computers listing installed software (the control read): %d" % with_software,
                    "Tools not connected to Axonius are not counted: an agent can be installed without Axonius reading its console"]
        if total == 0:
            return respond(0, extra, ["No connected EPP/EDR tool (%s) has an agent installed that is missing from its console, across %d computers listing installed software. Tools not connected to Axonius were not checked." % (", ".join(labels(names)), with_software)], [], summary, [], findings)
        shown = []
        for name in names:
            if per_adapter[name] > 0:
                shown.append("%s %d" % (TOOL_LABELS.get(name, name), per_adapter[name]))
        return respond(total, extra, [], ["%d in-scope computer(s) have an EPP/EDR agent installed that is missing from its console: %s" % (total, ", ".join(shown))], summary, [], findings,
                       ["For each tool listed, open its console and check why the computers are missing (agent never enrolled, enrolled to another tenant, record deleted or decommissioned); re-enrol or reinstall the agent. Axonius's 'Headless Agent' coverage query for that tool lists the computers."])
    except Exception:
        return not_evaluated("The combined read could not be evaluated")
