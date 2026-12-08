"""Transformation: staleSensorCount - ESET PROTECT (cloud, via ESET Connect), method getDevices.

Reads GET /v1/devices (Device Management API). The number of enrolled devices (not explicitly PENDING or
FAILED enrollment) whose lastSyncTime is more than WINDOW_DAYS older than the newest sync in the read, or
of the wall clock when the newest sync is itself older (a dark fleet), plus devices with no readable
lastSyncTime. ESET: lastSyncTime is "When the device was synchronized for the last time".
Source: ESET Connect Device Management v1 schema v1Device / v1ListDevicesResponse (fields lastSyncTime,
enrollmentStatus, devices, nextPageToken), per ESET's published OpenAPI spec (help.eset.com/eset_connect).

None (not evaluated) when the device list is missing, an error, or cut short (a nextPageToken left over, or
an Integration-Service truncation marker),
when there is no enrolled device, or when no device carries a readable lastSyncTime.
"""
import json
import re
from datetime import datetime, timedelta

WINDOW_DAYS = 15
FUTURE_SLACK_SECONDS = 86400
VENDOR = "ESET PROTECT"
TRUNCATED = "truncated"
UTC_SUFFIX = r"^(\.\d+)?(Z|\+00:00)?$"  # a plain string: Token-Service refuses any .compile() call
NOT_ENROLLED = ["DEVICE_ENROLLMENT_STATUS_PENDING", "DEVICE_ENROLLMENT_STATUS_FAILED"]


def extract_validation(input_data):
    if isinstance(input_data, dict) and "validation" in input_data and isinstance(input_data["validation"], dict):
        return input_data["validation"]
    return {"status": "unknown", "errors": [], "warnings": ["Legacy input format - no schema validation performed"]}


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    """Standardized 5-section transformation response."""
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    response_metadata = {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "2.0"}
    if metadata:
        response_metadata.update(metadata)
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if api_err_list else "success", "errors": api_err_list},
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", []),
            },
            "transformation": {
                "status": "error" if transform_err_list else "success",
                "errors": transform_err_list,
                "inputSummary": input_summary or {},
            },
            "evaluation": {
                "passReasons": pass_reasons or [],
                "failReasons": fail_reasons or [],
                "recommendations": recommendations or [],
                "additionalFindings": additional_findings or [],
            },
            "metadata": response_metadata,
        },
    }


def cut_short(level):
    """True when Integration-Service marked this level's read as truncated (it drops nextPageToken on merge)."""
    if level.get("paginationTruncated") is True or level.get("truncated") is True:
        return True
    stats = level.get("paginationStats")
    return isinstance(stats, dict) and any(isinstance(v, dict) and v.get("paginationTruncated") is True
                                           for v in stats.values())


def find_body(obj):
    """(body, error): the dict holding the 'devices' list, whatever wrapper Token-Service hands over.
    error is set when a level on the way is an error or is marked as cut short."""
    cur = obj
    for depth in range(6):
        if isinstance(cur, str):
            try:
                cur = json.loads(cur)
            except Exception:
                return None, None
        if not isinstance(cur, dict):
            return None, None
        if cut_short(cur):
            return None, TRUNCATED
        if isinstance(cur.get("devices"), list):
            return cur, None
        if cur.get("error") or cur.get("errors"):
            detail = cur.get("error") or cur.get("errors")
            if isinstance(detail, dict):
                detail = detail.get("message") or detail
            return None, json.dumps(detail)[:300]
        nxt = None
        for key in ["data", "result", "response", "apiResponse", "api_response", "Output"]:
            if isinstance(cur.get(key), (dict, str)):
                nxt = cur.get(key)
                break
        if nxt is None:
            return None, None
        cur = nxt
    return None, None


def complete_read(input):
    """(devices, None) for a complete device list, else (None, problem)."""
    raw = input.get("data") if isinstance(input, dict) and "validation" in input else input
    body, error = find_body(raw)
    if error is TRUNCATED or (isinstance(input, dict) and cut_short(input)):
        return None, "The ESET device list was cut short (pagination stopped early), so a partial read is not scored."
    if error is not None:
        return None, "ESET Connect returned an error instead of a device list: " + error
    if body is None:
        return None, "No ESET device list in the response; nothing to evaluate."
    next_token = body.get("nextPageToken")
    if isinstance(next_token, str) and next_token.strip():
        return None, "The ESET device list was cut short (a next page was not read), so a partial read is not scored."
    return [d for d in body["devices"] if isinstance(d, dict)], None


def enrolled(devices):
    """Devices not explicitly pending or failed enrollment (an absent status is ESET's default, not a refusal)."""
    return [d for d in devices if str(d.get("enrollmentStatus") or "").strip().upper() not in NOT_ENROLLED]


def last_sync(device):
    """Naive-UTC datetime from lastSyncTime, or None when absent or unparseable."""
    text = device.get("lastSyncTime")
    if not isinstance(text, str) or len(text) < 19:
        return None
    # Only UTC stamps: an offset would otherwise be dropped and the time read as UTC.
    if not re.match(UTC_SUFFIX, text[19:]):
        return None
    try:
        stamp = datetime.fromisoformat(text[:19])
    except Exception:
        return None
    # A stamp more than a day ahead of now is a clock or data fault, not a contact: treated as never synced,
    # so it cannot become the window anchor and make every real device look stale.
    if stamp > datetime.utcnow() + timedelta(seconds=FUTURE_SLACK_SECONDS):
        return None
    return stamp


def split_window(devices):
    """(judged, stale, newest): judged devices synced within WINDOW_DAYS of the newest sync, or of the
    wall clock when the newest sync is itself older than that (the whole fleet is dark)."""
    seen = [(d, last_sync(d)) for d in devices]
    dates = [t for d, t in seen if t is not None]
    if not dates:
        return [], [d for d, t in seen], None
    newest = max(dates)
    anchor = newest
    wall = datetime.utcnow()
    if newest < wall - timedelta(days=WINDOW_DAYS):
        anchor = wall
    judged = []
    stale = []
    for d, t in seen:
        if t is not None and (anchor - t) <= timedelta(days=WINDOW_DAYS):
            judged.append(d)
        else:
            stale.append(d)
    return judged, stale, newest


def name_of(device):
    return str(device.get("displayName") or device.get("uuid") or "unknown")


def listed(devices):
    return ", ".join(name_of(d) for d in devices[:10]) + ("" if len(devices) <= 10 else ", ...")


def not_measured(key, problem, validation, summary=None):
    return create_response(
        result={key: None},
        validation=validation,
        fail_reasons=[problem],
        api_errors=[problem],
        input_summary=summary,
        metadata={"transformationId": key, "vendor": VENDOR, "category": "epp"},
    )


def transform(input):
    key = "staleSensorCount"
    validation = extract_validation(input)
    try:
        devices, problem = complete_read(input)
        if problem is not None:
            return not_measured(key, problem, validation)
        managed = enrolled(devices)
        if not managed:
            return not_measured(key, "No enrolled ESET-managed device in the response; there is no device to count.",
                                validation, {"devices": len(devices)})
        judged, stale, newest = split_window(managed)
        if newest is None:
            return not_measured(key, "No enrolled ESET device carries a readable lastSyncTime; staleness cannot be "
                                "measured.", validation, {"enrolledDevices": len(managed)})
        count = len(stale)
        text = (str(count) + " of " + str(len(managed)) + " enrolled devices have not synced with ESET PROTECT within "
                + str(WINDOW_DAYS) + " days.")
        return create_response(
            result={key: count, "enrolledDevices": len(managed), "judgedDevices": len(judged),
                    "windowDays": WINDOW_DAYS, "newestSync": newest.isoformat()},
            validation=validation,
            pass_reasons=[text] if count == 0 else [],
            fail_reasons=[text] if count else [],
            recommendations=["Remove retired devices from ESET PROTECT, or bring these devices back online."] if count else [],
            additional_findings=["Stale: " + listed(stale)] if count else [],
            input_summary={"enrolledDevices": len(managed), "stale": count},
            metadata={"transformationId": key, "vendor": VENDOR, "category": "epp"},
        )
    except Exception as e:
        return create_response(
            result={key: None},
            validation=validation,
            transformation_errors=[str(e)],
            api_errors=["Transformation error: " + str(e)],
            fail_reasons=["Transformation error: " + str(e)],
            metadata={"transformationId": key, "vendor": VENDOR, "category": "epp"},
        )
