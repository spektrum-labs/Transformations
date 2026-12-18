"""Transformation: isRoamingClientAutoUpdateEnabled
Vendor: DNSFilter
Category: Secure Web Gateways / Roaming Client Management

Passes when the organisation's `user_agents_auto_update` setting is on: DNSFilter then updates the
roaming client (the "user agent") on every device of the organisation by itself.

Reads GET /v1/organizations/settings?organization_id=... (Integration-Service method
getOrganizationSettings). The body is a bare list with one record for the organisation:
[{"id": 123, "name": "...", "user_agents_auto_update": true, ...}]. It carries no billing or contact data.
A raw body may keep the list under `data`. The setting is read as a real boolean: a missing or odd
value is not measured. A per-device override is not read.

Anything but exactly one record (the server-side filter was ignored) is never judged: this check
grades one organisation. An error body, an empty list or the wrong envelope is not measured (None with
a dataCollection error).

Optional guidance input: a workflow may also deliver the roaming client list under an `agents` key (the settings
list then sits under `settings`). It only adds findings (clients behind the newest agent version, clients whose own
auto-update is off) to additionalFindings, recommendations and inputSummary; it never changes the value, the
pass or fail reasons or the data-collection status. The value stays the organisation-level setting.

Not-measured results word their failReason and recommendation by cause (nothing to measure, a refused request, an unknown
organisation, a transient failure, an unexpected format, more than one organisation); only a transient failure tells the
customer to run the check again. The cause changes wording only, never a value.

Runs in Token-Service's RestrictedPython sandbox: no map(), no names starting with `_`.
"""

import json
from datetime import datetime

CRITERIA_KEY = "isRoamingClientAutoUpdateEnabled"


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


def records_of(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("data", "settings"):
            if isinstance(data.get(key), list):
                return data[key]
    return None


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


def transform(input):
    validation = {"status": "unknown", "errors": [], "warnings": []}

    def not_measured(reason, cause, input_summary=None, transformation_errors=None):
        text = common_text(cause, "settings")
        return create_response(
            result={CRITERIA_KEY: None},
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

        records = records_of(data)
        if records is None:
            holder = data.get("settings") if isinstance(data, dict) and isinstance(data.get("settings"), dict) else data
            why = vendor_error(holder) or "body is not a settings list"
            return not_measured("DNSFilter returned no readable organisation settings: " + why, body_cause(holder, ("settings", "data")))
        if len(records) == 0:
            return not_measured("DNSFilter returned no readable organisation settings: the list is empty", "format")
        if len(records) != 1:
            return not_measured("DNSFilter returned " + str(len(records)) + " settings records; this check grades exactly one organization and does not aggregate across clients", "multi_org")

        organizations = set()
        readable = []
        for record in records:
            if isinstance(record, dict) and "user_agents_auto_update" in record:
                readable.append(record)
                if record.get("id") is not None:
                    organizations.add(str(record.get("id")))
        if len(organizations) > 1:
            return not_measured("The settings list spans " + str(len(organizations))
                                + " organizations; this check grades one organization and does not aggregate across clients", "multi_org")
        if len(readable) == 0:
            return not_measured("DNSFilter organisation settings carry no user_agents_auto_update field", "format")

        setting = readable[0].get("user_agents_auto_update")
        if not isinstance(setting, bool):
            return not_measured("DNSFilter user_agents_auto_update is not a true/false value", "format")

        summary = {"organizations": len(organizations) if organizations else 1, "userAgentsAutoUpdate": setting}
        result = {CRITERIA_KEY: setting}
        detail = agent_detail(data)
        findings = agent_findings(detail, False, True)
        summary.update(agent_summary(detail))
        recommendations = []
        if setting:
            if detail is not None and detail["behindNewestVersion"] > 0:
                recommendations.append("Update the " + str(detail["behindNewestVersion"])
                                       + " roaming clients that are behind; auto-update is on, so check that they are online and not blocked from reaching DNSFilter")
            if detail is not None and detail["perDeviceUpdateOff"] > 0:
                recommendations.append("Switch automatic updates back on for the " + str(detail["perDeviceUpdateOff"])
                                       + " roaming clients that have them off on the device")
            return create_response(
                result=result,
                validation=validation,
                pass_reasons=["The organisation setting for automatic roaming client updates is on: DNSFilter updates the roaming client on the organisation's devices by itself"],
                recommendations=recommendations,
                input_summary=summary,
                additional_findings=findings
            )
        recommendations.append("In the DNSFilter organisation settings, turn on automatic roaming client updates so every device keeps the current agent")
        if detail is not None and detail["behindNewestVersion"] > 0:
            recommendations.append("Until it is on, update the " + str(detail["behindNewestVersion"]) + " roaming clients that run an older agent by hand")
        return create_response(
            result=result,
            validation=validation,
            fail_reasons=["The organisation setting for automatic roaming client updates is off: roaming clients are not updated automatically"],
            recommendations=recommendations,
            input_summary=summary,
            additional_findings=findings
        )

    except Exception as e:
        validation = {"status": "error", "errors": [], "warnings": []}
        return not_measured("Transformation error: " + str(e), "format",
                            transformation_errors=[str(e)])
