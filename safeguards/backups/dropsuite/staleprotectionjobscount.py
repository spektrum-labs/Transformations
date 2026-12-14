"""Transformation: staleProtectionJobsCount
Vendor: NinjaOne SaaS Backup (formerly Dropsuite)  |  Category: Backups
Method: getProtectedWorkloads (Integration-Service workflow, results merged into one object)

  Six read-only GETs for one organization, each a bare JSON array paged with ?page=N, merged under:
    calendars              GET {serverUrl}/calendars
    onedrives              GET {serverUrl}/onedrives
    sharepointDomains      GET {serverUrl}/sharepoints/domains
    teamsAndGroupsDomains  GET {serverUrl}/teams_and_groups/domains
    sharedDriveDomains     GET {serverUrl}/shareddrives/domains
    googleDrives           GET {serverUrl}/googledrives
  https://www.ninjaone.com/docs/backup/saas-backup/getting-started/rest-api-reference/

Each step runs with continueOnError and reportPagination: a failed read leaves {"stepError": true, ...} under its
key, and paginationStats.<key>.paginationTruncated says whether the read was cut at maxPages. A workload is read
completely only when its key holds a list of objects AND paginationStats.<key>.paginationTruncated is exactly
false; anything else (absent, stepError, truncated, no stats, an unrecognised value) is unread.

Returns the number of active items (deactivated_since null or absent) across all six workloads whose last_backup
is null, unparseable, more than a day in the future or older than 7 days at evaluation time, or whose errors field
is a non-empty string or object. The requirement compares isEquals "0".
None (Not evaluated) when ANY workload was not read completely, for an error or refusal of the whole call, an
unrecognised shape, or when no active item is listed (an empty population is not measured, never 0).

Items are accounts, drives or domains: the SharePoint, Teams and Groups, and Shared Drive lists are per-domain
rollups, so a stale site or team inside a domain whose last_backup is recent is not seen. Google Drive items have
no deactivation field, so a drive is always active.

Proves: every active item of this organization was read and N of them have no backup in the last 7 days or report
a backup error.
Does not prove: what the backups contain, or that a restore works.
"""

import json
import re
from datetime import datetime, timedelta, timezone

KEY = "staleProtectionJobsCount"
NONE_MEANS_NOT_EVALUATED = (KEY,)
METHOD = "getProtectedWorkloads"
VENDOR = "NinjaOne SaaS Backup (formerly Dropsuite)"
CATEGORY = "Backups"
WORKLOADS = [("calendars", "Calendars"), ("onedrives", "OneDrive"), ("sharepointDomains", "SharePoint domains"),
             ("teamsAndGroupsDomains", "Teams and Groups domains"), ("sharedDriveDomains", "Shared Drive domains"),
             ("googleDrives", "Google Drives")]
WRAPPER_KEYS = ["apiResponse", "api_response", "response", "result", "Output", "_response_data"]
ISO_TIME = r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)?$"
FUTURE_TOLERANCE = timedelta(days=1)
STALE_AFTER = timedelta(days=7)


def decode(value):
    """A body as an object: dicts and lists as they are, JSON text or bytes parsed, else None."""
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except Exception:
            return None
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return None
    return value


def is_workload_body(value):
    if not isinstance(value, dict):
        return False
    for name, label in WORKLOADS:
        if name in value:
            return True
    return "paginationStats" in value


def unwrap(value):
    """Strip the envelopes down to the merged workflow object: (body, problem). Every layer is checked with
    call_problem, so an error on an outer envelope is not lost when a healthy-looking body sits inside it."""
    value = decode(value)
    for step in range(5):
        if not isinstance(value, dict):
            return value, None
        problem = call_problem(value)
        if problem is not None:
            return None, problem
        if is_workload_body(value):
            return value, None
        if "validation" in value and "data" in value and isinstance(value.get("validation"), dict):
            value = decode(value.get("data"))
            continue
        moved = False
        for key in WRAPPER_KEYS:
            inner = decode(value.get(key))
            if isinstance(inner, dict):
                value = inner
                moved = True
                break
        if not moved:
            return value, None
    # Loop exhausted: the last layer reached is still checked, or a flagged body could pass.
    return value, (call_problem(value) if isinstance(value, dict) else None)


def as_int(value):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def call_problem(body):
    """Why the whole response is not evidence ({status, text}), or None."""
    validation = body.get("validation")
    if isinstance(validation, dict) and validation.get("status") == "invalid":
        return {"status": None, "text": "Token-Service marked the response invalid"}
    marker = body.get("vendorErrorAsResponse")
    if marker is not None:
        status = marker.get("status") if isinstance(marker, dict) else None
        return {"status": as_int(status), "text": "SaaS Backup refused the call"}
    status = as_int(body.get("statusCode")) or as_int(body.get("status_code"))
    if body.get("error") not in (None, False, "", 0):
        return {"status": status, "text": "Integration-Service returned an error for the call"}
    if status is not None and status >= 400:
        return {"status": status, "text": "the call answered HTTP " + str(status)}
    if body.get("errors") not in (None, "", [], {}):
        return {"status": status, "text": "SaaS Backup returned an error body"}
    return None


def parse_utc(text):
    """An ISO 8601 timestamp (no zone means UTC; Z or +HH:MM is honoured) as an aware datetime, else None.
    No strptime (the sandbox refuses it)."""
    if not isinstance(text, str):
        return None
    m = re.match(ISO_TIME, text.strip())
    if not m:
        return None
    zone = m.group(8)
    try:
        offset = timedelta(0)
        if zone is not None and zone != "Z":
            offset = timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
            if zone[0] == "-":
                offset = -offset
        return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)),
                        int(m.group(6)), tzinfo=timezone(offset))
    except Exception:
        return None


def read_workloads(body):
    """{name: items} for each workload read completely, and {label: why} for each that was not."""
    stats = body.get("paginationStats")
    stats = stats if isinstance(stats, dict) else {}
    complete = {}
    unread = {}
    for name, label in WORKLOADS:
        value = body.get(name)
        stat = stats.get(name)
        truncated = stat.get("paginationTruncated") if isinstance(stat, dict) else None
        if name not in body:
            unread[label] = "not read"
        elif isinstance(value, dict) and value.get("stepError") is True:
            status = as_int(value.get("statusCode"))
            unread[label] = "the read failed" + (" (HTTP " + str(status) + ")" if status is not None else "")
        elif not isinstance(value, list):
            unread[label] = "unrecognised response"
        elif truncated is True:
            unread[label] = "partial read (more pages than the read limit)"
        elif truncated is not False:
            unread[label] = "no pagination status, so the read may be partial"
        elif len([i for i in value if not isinstance(i, dict)]) > 0:
            unread[label] = "an entry could not be read"
        elif len([i for i in value if i.get("deactivated_since") is not None
                  and parse_utc(i.get("deactivated_since")) is None]) > 0:
            unread[label] = "an entry has an unreadable deactivated_since"
        else:
            complete[name] = value
    return complete, unread


def is_active(item):
    return item.get("deactivated_since") is None


def backup_time(item, now):
    """The item's last_backup as a datetime, or None when absent, unparseable or implausibly in the future."""
    when = parse_utc(item.get("last_backup"))
    if when is None or when > now + FUTURE_TOLERANCE:
        return None
    return when


def create_response(result, pass_reasons=None, fail_reasons=None, recommendations=None,
                    input_summary=None, api_errors=None):
    api_err_list = api_errors or []
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if api_err_list else "success", "errors": api_err_list},
            "validation": {"status": "unknown", "errors": [], "warnings": []},
            "transformation": {"status": "success", "errors": [], "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [],
                           "recommendations": recommendations or [], "additionalFindings": []},
            "metadata": {
                "evaluatedAt": datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z",
                "schemaVersion": "2.0", "transformationId": KEY, "vendor": VENDOR, "category": CATEGORY,
                "method": METHOD,
            },
        },
    }


def not_evaluated(reason, status=None, input_summary=None):
    """Nothing was measured: the key is None (Not evaluated), never True and never False."""
    text = "Not evaluated: " + reason
    out = create_response({KEY: None}, fail_reasons=[text], api_errors=[text], input_summary=input_summary)
    if status in (401, 403):
        out["additionalInfo"]["dataCollection"]["errorCode"] = "permission_not_granted"
        out["additionalInfo"]["evaluation"]["recommendations"] = [
            "Check the Reseller Token (partner portal Settings > API Settings > API Information) and the "
            "organization's Authentication Token (Organizations > the organization > Login Accounts > API), "
            "and that API access is enabled for the partner account."]
    return out


def describe(unread):
    return "; ".join([label + ": " + why for label, why in unread.items()])


def has_error(item):
    errors = item.get("errors")
    if errors is None:
        return False
    if isinstance(errors, str):
        return errors.strip() != ""
    if isinstance(errors, (dict, list)):
        return len(errors) > 0
    return True


def item_name(item, label):
    for field in ("id", "drive_account_id"):
        value = item.get(field)
        if isinstance(value, (int, str)) and not isinstance(value, bool) and str(value) != "":
            return label + " " + str(value)[:40]
    return label + " (no id)"


def measure(input):
    body, problem = unwrap(input)
    if problem is not None:
        return not_evaluated(problem["text"] + "; nothing was measured.", problem["status"])
    if not isinstance(body, dict):
        return not_evaluated("no SaaS Backup workload response was returned")
    if not is_workload_body(body):
        return not_evaluated("the response is not the SaaS Backup workload summary")
    complete, unread = read_workloads(body)
    if unread:
        statuses = [as_int(body.get(n).get("statusCode")) for n, l in WORKLOADS
                    if isinstance(body.get(n), dict) and body.get(n).get("stepError") is True]
        status = statuses[0] if statuses and len(statuses) == len(unread) and len(set(statuses)) == 1 else None
        return not_evaluated(str(len(unread)) + " of 6 workloads could not be read completely, so stale items "
                             "cannot be counted (" + describe(unread) + ").", status,
                             {"workloadsRead": len(complete), "workloadsUnread": len(unread)})
    now = datetime.now(timezone.utc)
    active = 0
    stale = []
    for name, label in WORKLOADS:
        for item in complete[name]:
            if not is_active(item):
                continue
            active = active + 1
            when = backup_time(item, now)
            if when is None:
                stale.append(item_name(item, label) + ": no readable last backup")
            elif now - when > STALE_AFTER:
                stale.append(item_name(item, label) + ": last backup " + when.date().isoformat())
            elif has_error(item):
                stale.append(item_name(item, label) + ": backup error reported")
    summary = {"workloadsRead": len(complete), "activeItems": active, "staleItems": len(stale)}
    if active == 0:
        return not_evaluated("SaaS Backup lists no active item in any of the six workloads, so there is nothing "
                             "to count.", None, summary)
    result = {KEY: len(stale), "staleItems": stale[:20]}
    if not stale:
        return create_response(result, pass_reasons=[
            "All " + str(active) + " active item(s) across the six workloads have a backup in the last 7 days and "
            "report no backup error."], input_summary=summary)
    return create_response(result, fail_reasons=[
        str(len(stale)) + " of " + str(active) + " active item(s) have no backup in the last 7 days or report a "
        "backup error: " + ", ".join(stale[:10]) + "."],
        recommendations=["In the SaaS Backup partner portal open the organization and repair or restart the "
                         "backups of the listed items. Deactivate accounts and domains that no longer need protection. "
                         "The API reports no deactivation for Google Drive items, so a listed drive counts until "
                         "its backup is current again."],
        input_summary=summary)


def criteria_unmeasured(result):
    """True when every criterion this file answers that the result carries is None."""
    present = [k for k in NONE_MEANS_NOT_EVALUATED if k in result]
    return len(present) > 0 and all(result[k] is None for k in present)


def transform(input):
    try:
        out = measure(input)
    except Exception:
        return not_evaluated("the SaaS Backup workload response could not be processed")
    # Token-Service grades a None criterion as failed unless dataCollection.status is "error".
    if criteria_unmeasured(out["transformedResponse"]) and out["additionalInfo"]["dataCollection"]["status"] != "error":
        return not_evaluated("the response could not answer this check")
    return out
