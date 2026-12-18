"""Transformation: roamingClientProtectedPercentage
Vendor: DNSFilter
Category: Secure Web Gateways / Roaming Client Management

The percentage of the organisation's live roaming clients (DNSFilter "user agents") that are in the
`protected` state: protected / (protected + unprotected + bypassed), reported floored to two decimals (the pass/fail decision uses exact integer arithmetic). Offline clients
(DNSFilter's uninstalled and pending-uninstall states) are not part of the population.

Reads GET /v1/user_agents/counts?organization_ids=... (Integration-Service method getRoamingClientCounts):
{"protected": N, "unprotected": N, "bypassed": N, "pending_uninstall": N, "uninstalled": N, "all": N}.
The counts come from the vendor already filtered to the organisation, so a full fleet is read without
paging.

An organisation with no live roaming client has no percentage: the answer is not measured (None with a
dataCollection error), never 0 and never 100. An error body, a non-numeric count, a body with the
counts missing or the wrong envelope is not measured as well. The value is a number, not a pass/fail:
the bar (95 percent) belongs to the requirement bundle; REQUIRED_PERCENT only words the pass and fail reasons and is
echoed in the result as passBar (and in inputSummary as requiredPercent).

Optional guidance input: a workflow may also deliver the roaming client list under an `agents` key (counts then sit
under `counts`). It only adds breakdowns to additionalFindings, recommendations and inputSummary; it never changes the
value, the pass or fail reasons or the data-collection status.

Not-measured results word their failReason and recommendation by cause (nothing to measure, a refused request, an unknown
organisation, a transient failure, an unexpected format, more than one organisation); only a transient failure tells the
customer to run the check again. The cause changes wording only, never a value.

Runs in Token-Service's RestrictedPython sandbox: no map(), no names starting with `_`.
"""

import json
import math
from datetime import datetime

CRITERIA_KEY = "roamingClientProtectedPercentage"

# The pass bar is 95 percent (decision recorded 16 Dec). The value this check emits is the percentage itself; the
# requirement bundle holds the bar (roamingClientProtectedPercentage >= 95). This constant words the pass and fail
# reasons and is echoed in the result as passBar (and in inputSummary as requiredPercent), so the two must be kept equal.
REQUIRED_PERCENT = 95


def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for attempt in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), dict):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped:
                break
    return data, {"status": "unknown", "errors": [], "warnings": ["Legacy input format"]}


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, transformation_errors=None, api_errors=None,
                    additional_findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {
                "status": "error" if (api_errors or []) else "success",
                "errors": api_errors or []
            },
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", [])
            },
            "transformation": {
                "status": "error" if (transformation_errors or []) else "success",
                "errors": transformation_errors or [],
                "inputSummary": input_summary or {}
            },
            "evaluation": {
                "passReasons": pass_reasons or [],
                "failReasons": fail_reasons or [],
                "recommendations": recommendations or [],
                "additionalFindings": additional_findings or []
            },
            "metadata": {
                "evaluatedAt": datetime.utcnow().isoformat() + "Z",
                "schemaVersion": "1.0",
                "transformationId": CRITERIA_KEY,
                "vendor": "DNSFilter",
                "category": "Secure Web Gateways"
            }
        }
    }


def parse_body(input):
    if isinstance(input, str):
        return json.loads(input)
    if isinstance(input, bytes):
        return json.loads(input.decode("utf-8"))
    return input


def vendor_error(data):
    """A one-line reason when the body is an error or an empty body, else None."""
    if isinstance(data, dict):
        if not data:
            return "body is empty"
        for key in ("error", "errors", "message"):
            if key in data:
                return "vendor " + key + ": " + str(data[key])[:200]
    return None


# Words that sit next to an HTTP status number in an error text. A bare 401, 403, 404, 429 or 5xx counts only next to one of
# these (or as the whole text), so an echoed id ("Organization 401") or a timestamp ("12.429+00:00") never classifies.
STATUS_WORDS = ("status", "http", "code", "error")
NOT_FOUND_MARKS = (" not found ", " unable to find the object ", " couldn t find ", " couldnt find ")
AUTH_MARKS = (" forbidden ", " unauthorized ", " unauthorised ", " not authorized ", " not authorised ", " unauthenticated ",
              " authentication failed ", " access denied ", " permission denied ", " invalid api key ", " invalid api token ",
              " invalid token ", " invalid key ", " expired api key ", " expired api token ", " expired token ", " expired key ",
              " do not belong to any active ")
TRANSIENT_MARKS = (" timeout ", " timed out ", " time out ", " rate limit ", " rate limited ", " too many requests ",
                   " internal server error ", " bad gateway ", " service unavailable ", " html ")


def words_of(text):
    """Lower-case alphanumeric words of a text, so a status code or phrase is matched as a whole word."""
    found = []
    word = ""
    for ch in str(text).lower():
        if ch.isalnum():
            word = word + ch
        else:
            if word != "":
                found.append(word)
            word = ""
    if word != "":
        found.append(word)
    return found


def status_near(words, numbers):
    """True when one of the status numbers is the whole text or sits next to a status word."""
    for index in range(len(words)):
        if words[index] in numbers:
            if len(words) == 1:
                return True
            before = words[index - 1] if index > 0 else ""
            after = words[index + 1] if index + 1 < len(words) else ""
            if before in STATUS_WORDS or after in STATUS_WORDS:
                return True
    return False


def cause_of_text(text):
    """What an error text points to: 'not_found' (an unknown organisation), 'auth' (a refused or invalid key), 'transient'
    (rate limit, timeout, a 5xx, an HTML page) or 'format' when nothing is recognised. Not found is tested first, so a
    refusal that also says the object is missing is worded as the missing object. Only the wording changes, never a value."""
    words = words_of(text)
    padded = " " + " ".join(words) + " "
    for mark in NOT_FOUND_MARKS:
        if mark in padded:
            return "not_found"
    if status_near(words, ("404",)):
        return "not_found"
    for mark in AUTH_MARKS:
        if mark in padded:
            return "auth"
    if status_near(words, ("401", "403")):
        return "auth"
    for mark in TRANSIENT_MARKS:
        if mark in padded:
            return "transient"
    if status_near(words, ("429", "500", "502", "503", "504")):
        return "transient"
    for word in words:
        if word.startswith("throttl"):
            return "transient"
    return "format"


def vendor_value(data):
    """The full (untruncated) text of the vendor's error/errors/message key, or None; the display text is cut, this is not."""
    if isinstance(data, dict):
        for key in ("error", "errors", "message"):
            if key in data:
                return str(data[key])
    return None


def body_cause(data, keys=()):
    """The cause of an unreadable body, read from the unwrapped holder (the counts, policies or settings value):
    an error body is classified on its full vendor text ('vendor_error' when no mark is recognised); a string (a page that
    is not an object, also one held under one of `keys`) is classified on its text and counts as transient when nothing is
    recognised; anything else is a well-formed but unexpected shape ('format')."""
    text = data if isinstance(data, str) else None
    if text is None and isinstance(data, dict):
        value = vendor_value(data)
        if value is not None:
            found = cause_of_text(value)
            return "vendor_error" if found == "format" else found
        for key in keys:
            if isinstance(data.get(key), str):
                text = data[key]
                break
    if text is None:
        return "format"
    found = cause_of_text(text)
    return "transient" if found == "format" else found


def common_text(cause, resource):
    """(failReason, recommendation) for every cause the checks share; an unknown cause is worded as an unexpected format."""
    if cause == "auth":
        return ("DNSFilter refused the request (not authorised)",
                "Check that the DNSFilter API key is valid and can read the organisation's " + resource + ".")
    if cause == "transient":
        return ("DNSFilter did not return usable data for this request", "Run the check again later.")
    if cause == "not_found":
        return ("DNSFilter could not find the organisation ID set on this connection",
                "Check that the organisation ID on the DNSFilter connection is your own DNSFilter organisation ID (an MSP enters its own organisation, not a client's).")
    if cause == "multi_org":
        return ("The DNSFilter response covers more than one organisation",
                "Check that the organisation ID on the connection is your own DNSFilter organisation ID and the API key belongs to it.")
    if cause == "vendor_error":
        return ("DNSFilter returned an error for this request",
                "If this persists, check the DNSFilter connection settings or contact Spektrum support.")
    return ("DNSFilter returned data in an unexpected format",
            "No action is needed from you; contact Spektrum support if this persists.")


def counts_body(data):
    """The object that holds the counts: the body itself, or its `counts` key (workflow output key) or `data`."""
    if isinstance(data, dict) and "protected" not in data:
        for key in ("counts", "data"):
            if isinstance(data.get(key), dict):
                return data[key]
    return data


def counts_of(data):
    """The roaming client counts as ints, or None."""
    data = counts_body(data)
    if not isinstance(data, dict):
        return None
    found = {}
    for key in ("protected", "unprotected", "bypassed", "pending_uninstall", "uninstalled", "all"):
        value = data.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        found[key] = value
    # The buckets must add up to `all`: a body whose buckets leave clients out (another bucket, such as offline,
    # holds the rest) cannot give a percentage or a count.
    if found["all"] != (found["protected"] + found["unprotected"] + found["bypassed"]
                        + found["pending_uninstall"] + found["uninstalled"]):
        return None
    return found


def excluded_text(counts):
    """What is left out of the population: offline clients (DNSFilter's uninstalled and pending-uninstall states)."""
    return (str(counts["uninstalled"]) + " uninstalled and " + str(counts["pending_uninstall"])
            + " pending-uninstall (offline) clients are not counted")


# Guidance only: the optional workflow step getRoamingClientList (GET /v1/user_agents, one page of up to 1500)
# lands under the `agents` key. Nothing below can change a value, a reason about the verdict or the dataCollection
# status: every read of it sits in agent_detail(), which returns None when the list is absent, an error marker or odd.
PAGE_SIZE = 1500


def agent_list_of(data):
    """(items, complete) from the optional `agents` key, or (None, False) when it is absent or not a list."""
    holder = data.get("agents") if isinstance(data, dict) else None
    if isinstance(holder, dict) and isinstance(holder.get("data"), list):
        links = holder.get("links")
        more = isinstance(links, dict) and bool(links.get("next"))
        return holder["data"], (not more) and len(holder["data"]) < PAGE_SIZE
    if isinstance(holder, list):
        return holder, len(holder) < PAGE_SIZE
    return None, False


def version_key(text):
    """'3.8.15' -> [3, 8, 15]; None when the version is not dotted whole numbers."""
    if not isinstance(text, str) or text.strip() == "":
        return None
    parts = []
    for piece in text.strip().split("."):
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    return parts


def label_of(value):
    """A short text label for a vendor value: odd types become text, empty becomes 'unknown'."""
    if isinstance(value, str) and value.strip() != "":
        return value.strip()[:40]
    if value is None or isinstance(value, (dict, list)) or value == "":
        return "unknown"
    return str(value)[:40]


def bump(table, name):
    table[name] = table.get(name, 0) + 1


def agent_detail(data):
    """Breakdown of the live roaming clients from the optional list, or None. Never raises."""
    try:
        items, complete = agent_list_of(data)
        if items is None:
            return None
        live = []
        for item in items:
            attrs = item.get("attributes") if isinstance(item, dict) else None
            if isinstance(attrs, dict) and attrs.get("status") == "active":
                live.append(attrs)
        newest = {}
        for attrs in live:
            key = version_key(attrs.get("agent_version"))
            kind = label_of(attrs.get("agent_type"))
            if key is not None and (kind not in newest or key > newest[kind]):
                newest[kind] = key
        detail = {"listedLiveClients": len(live), "complete": complete, "notProtectedByState": {},
                  "notProtectedByType": {}, "behindNewestVersion": 0, "behindByType": {}, "perDeviceUpdateOff": 0}
        for attrs in live:
            kind = label_of(attrs.get("agent_type"))
            if attrs.get("agent_state") != "protected":
                bump(detail["notProtectedByState"], label_of(attrs.get("agent_state")))
                bump(detail["notProtectedByType"], kind)
            key = version_key(attrs.get("agent_version"))
            if key is not None and kind in newest and key < newest[kind]:
                detail["behindNewestVersion"] = detail["behindNewestVersion"] + 1
                bump(detail["behindByType"], kind)
            setting = attrs.get("device_setting")
            if isinstance(setting, dict) and setting.get("auto_updates") is False:
                detail["perDeviceUpdateOff"] = detail["perDeviceUpdateOff"] + 1
        return detail
    except Exception:
        return None


def tally_text(table):
    return ", ".join([name + " " + str(table[name]) for name in sorted(table)])


def agent_findings(detail, want_states, want_versions):
    """Guidance lines from agent_detail() output. Empty when detail is None."""
    lines = []
    if detail is None:
        return lines
    try:
        return agent_lines(detail, want_states, want_versions)
    except Exception:
        return []


def agent_lines(detail, want_states, want_versions):
    lines = []
    if not detail["complete"]:
        lines.append("The roaming client list has more than one page, so the client breakdown below covers only the first "
                     + str(detail["listedLiveClients"]) + " live clients; the counts used for the value are complete")
    if want_states and detail["notProtectedByState"]:
        lines.append("Live clients that are not protected, by state: " + tally_text(detail["notProtectedByState"])
                     + "; by agent type: " + tally_text(detail["notProtectedByType"]))
    if want_versions and detail["behindNewestVersion"] > 0:
        lines.append(str(detail["behindNewestVersion"]) + " of " + str(detail["listedLiveClients"])
                     + " live clients run an agent older than the newest version in use in this organisation (by agent type: "
                     + tally_text(detail["behindByType"]) + ")")
    if want_versions and detail["perDeviceUpdateOff"] > 0:
        lines.append(str(detail["perDeviceUpdateOff"]) + " live clients have automatic updates switched off on the device itself")
    return lines


def agent_summary(detail):
    if detail is None:
        return {}
    return {"agentDetail": {"listedLiveClients": detail["listedLiveClients"], "listComplete": detail["complete"],
                            "notProtectedByState": detail["notProtectedByState"],
                            "behindNewestVersion": detail["behindNewestVersion"],
                            "perDeviceUpdateOff": detail["perDeviceUpdateOff"]}}


def cause_text(cause, offline=0):
    """(failReason, recommendation) for a not-measured result; the real cause is worded, a re-run is only for transient."""
    if cause == "empty_fleet":
        if offline > 0:
            seen = ("and only " + str(offline) + " offline (uninstalled or pending-uninstall) roaming client"
                    + (" exists" if offline == 1 else "s exist"))
            fail = "No live DNSFilter roaming clients were found for this organisation, " + seen + ", so there is no protection percentage to measure"
        else:
            fail = "No live DNSFilter roaming clients were found for this organisation, so there is no protection percentage to measure"
        return (fail, "If devices leave the office network, install the DNSFilter roaming client on them; this check is measured "
                      "once at least one client is active. If filtering is done through DNSFilter networks only, nothing needs to change.")
    return common_text(cause, "roaming clients")


def transform(input):
    validation = {"status": "unknown", "errors": [], "warnings": []}

    def not_measured(reason, cause, input_summary=None, transformation_errors=None, offline=0):
        text = cause_text(cause, offline)
        return create_response(
            result={CRITERIA_KEY: None, "liveRoamingClients": None, "protectedRoamingClients": None,
                    "passBar": REQUIRED_PERCENT},
            validation=validation,
            api_errors=[reason],
            fail_reasons=[text[0]],
            recommendations=[text[1]],
            input_summary=input_summary,
            transformation_errors=transformation_errors
        )

    try:
        try:
            parsed = parse_body(input)
        except ValueError as e:
            # The JSON parse step only: a page that is not JSON. Its text can still show a refusal or a missing object.
            validation = {"status": "error", "errors": [], "warnings": []}
            raw = input.decode("utf-8", "replace") if isinstance(input, bytes) else (input if isinstance(input, str) else "")
            found = cause_of_text(raw)
            return not_measured("Transformation error: " + str(e), "transient" if found == "format" else found,
                                transformation_errors=[str(e)])
        data, validation = extract_input(parsed)

        if validation.get("status") == "failed":
            errors = validation.get("errors", []) or ["schema rejected the body"]
            return not_measured("Input validation failed: " + "; ".join(str(e) for e in errors), "format")

        counts = counts_of(data)
        if counts is None:
            why = vendor_error(counts_body(data)) or "body is not a roaming client counts object whose buckets add up to `all`"
            return not_measured("DNSFilter returned no readable roaming client counts: " + why, body_cause(counts_body(data), ("counts", "data")))

        live = counts["protected"] + counts["unprotected"] + counts["bypassed"]
        summary = {"liveRoamingClients": live, "protectedRoamingClients": counts["protected"],
                   "unprotectedRoamingClients": counts["unprotected"], "bypassedRoamingClients": counts["bypassed"],
                   "uninstalledRoamingClients": counts["uninstalled"],
                   "pendingUninstallRoamingClients": counts["pending_uninstall"], "requiredPercent": REQUIRED_PERCENT}
        if live == 0:
            return not_measured("DNSFilter reports no live roaming clients for the organisation, so there is no percentage to measure", "empty_fleet",
                                input_summary=summary,
                                offline=counts["uninstalled"] + counts["pending_uninstall"])

        # The pass/fail decision is made in integers so a rounded display value can never lift a miss to a pass
        # (94.995 percent displays as 94.99, not 95.0); the displayed value is floored to two decimals.
        meets_bar = counts["protected"] * 100 >= REQUIRED_PERCENT * live
        percentage = math.floor((counts["protected"] * 10000) // live) / 100
        result = {CRITERIA_KEY: percentage, "liveRoamingClients": live, "protectedRoamingClients": counts["protected"],
                  "passBar": REQUIRED_PERCENT}
        text = ("Protected " + str(counts["protected"]) + " of " + str(live) + " live DNSFilter roaming clients ("
                + str(percentage) + "%)")
        offline = excluded_text(counts)

        detail = agent_detail(data)
        findings = agent_findings(detail, True, True)
        summary.update(agent_summary(detail))

        if meets_bar:
            findings.insert(0, "Offline clients are excluded from the percentage: " + offline)
            recommendations = []
            if detail is not None and detail["behindNewestVersion"] > 0:
                recommendations.append("Update the " + str(detail["behindNewestVersion"])
                                       + " roaming clients that run an older agent and keep organisation auto-update on")
            return create_response(
                result=result, validation=validation,
                pass_reasons=[text + ", meets the " + str(REQUIRED_PERCENT) + "% bar. " + offline],
                recommendations=recommendations, input_summary=summary, additional_findings=findings)

        missing = counts["unprotected"] + counts["bypassed"]
        need = (REQUIRED_PERCENT * live + 99) // 100 - counts["protected"]
        reason = (text + ", below the " + str(REQUIRED_PERCENT) + "% bar. Not protected: " + str(counts["unprotected"])
                  + " unprotected and " + str(counts["bypassed"]) + " bypassed. " + offline
                  + ". " + str(need) + " more protected client" + ("" if need == 1 else "s") + " needed to reach " + str(REQUIRED_PERCENT) + "%")
        recommendations = []
        if counts["unprotected"] > 0:
            recommendations.append("In the DNSFilter Roaming Clients list, open the " + str(counts["unprotected"])
                                   + " unprotected clients and restore protection: confirm the agent is running and can reach DNSFilter, then reinstall it on devices where it will not start")
        if counts["bypassed"] > 0:
            recommendations.append("Find out why filtering is bypassed on the " + str(counts["bypassed"])
                                   + " bypassed clients and switch the bypass off, or uninstall the agent from devices that no longer need it")
        if detail is not None and detail["behindNewestVersion"] > 0:
            recommendations.append("Update the " + str(detail["behindNewestVersion"])
                                   + " roaming clients that run an older agent; an outdated agent is a common cause of unprotected clients")
        recommendations.append("Retire devices that are gone by uninstalling their client in DNSFilter; offline clients are already excluded, but only the protected share of live clients counts toward " + str(REQUIRED_PERCENT) + "%")
        findings.insert(0, "Gap to the bar: " + str(need) + " of the " + str(missing) + " not-protected clients must become protected (bar " + str(REQUIRED_PERCENT) + "% of " + str(live) + " live clients)")
        return create_response(
            result=result, validation=validation, fail_reasons=[reason],
            recommendations=recommendations, input_summary=summary, additional_findings=findings)

    except Exception as e:
        validation = {"status": "error", "errors": [], "warnings": []}
        return not_measured("Transformation error: " + str(e), "format",
                            transformation_errors=[str(e)])
