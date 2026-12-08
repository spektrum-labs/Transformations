"""Transformation: isEPPEnabled - ESET PROTECT (cloud, via ESET Connect), method getDevices.

Reads GET /v1/devices (Device Management API). True when every judged device carries a
positive protection signal: an activated ESET product (activeProducts non-empty) and a
functionalityStatus of OK or ATTENTION_RECOMMENDED, never DEVICE_FUNCTIONALITY_STATUS_ATTENTION_REQUIRED. ESET derives that
status from "the severity of the worst issue currently occurring on the device"; ATTENTION_REQUIRED
means "Critical issues exist (for example, severe security risks)". ATTENTION_RECOMMENDED passes and
is listed as a finding.

Judged devices: not explicitly PENDING or FAILED enrollment, and last synced within WINDOW_DAYS of the
newest sync in the read (the wall clock when the newest sync is itself older: a dark fleet). Older or
never-synced devices are staleSensorCount, not judged here. Muted devices are judged: muting hides a
device from ESET dashboards, it does not make it healthy.

A device with no activeProducts (missing or empty) is not shown as protected: it is handled like an unreadable
status. Mobile devices (isMobile true, or a smartphone or tablet deviceType) with no activeProducts are counted,
not judged. A lastSyncTime more than a day in the future counts as never synced.

None (not evaluated) when the device list is missing, an error, or cut short (a nextPageToken left
over), when no device is in the window, or when no judged device is ATTENTION_REQUIRED but one has no
readable functionalityStatus or no active product. ESET's JSON can omit a field at its default value, so an
absent status or product list is unreadable, never OK.
"""
import json
from datetime import datetime, timedelta

WINDOW_DAYS = 15
FUTURE_SLACK_SECONDS = 86400
VENDOR = "ESET PROTECT"
STATUS_OK = "DEVICE_FUNCTIONALITY_STATUS_OK"
STATUS_RECOMMENDED = "DEVICE_FUNCTIONALITY_STATUS_ATTENTION_RECOMMENDED"
STATUS_REQUIRED = "DEVICE_FUNCTIONALITY_STATUS_ATTENTION_REQUIRED"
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


def find_body(obj):
    """(body, error): the dict holding the 'devices' list, whatever wrapper Token-Service hands over."""
    cur = obj
    for depth in range(6):
        if isinstance(cur, str):
            try:
                cur = json.loads(cur)
            except Exception:
                return None, None
        if not isinstance(cur, dict):
            return None, None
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


def status_of(device):
    return str(device.get("functionalityStatus") or "").strip().upper()


def has_product(device):
    products = device.get("activeProducts")
    return isinstance(products, list) and len(products) > 0


def is_mobile(device):
    kind = str(device.get("deviceType") or "").upper()
    return device.get("isMobile") is True or kind.endswith("SMARTPHONE") or kind.endswith("TABLET")


def mobile_not_judged(device):
    # A product-less phone is counted, not judged, unless it reports a critical issue: that still fails.
    return is_mobile(device) and not has_product(device) and status_of(device) != STATUS_REQUIRED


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
    key = "isEPPEnabled"
    validation = extract_validation(input)
    try:
        devices, problem = complete_read(input)
        if problem is not None:
            return not_measured(key, problem, validation)
        managed = enrolled(devices)
        if not managed:
            return not_measured(key, "No enrolled ESET-managed device in the response; there is no device to judge.",
                                validation, {"devices": len(devices)})
        in_window, stale, newest = split_window(managed)
        mobile_skipped = [d for d in in_window if mobile_not_judged(d)]
        judged = [d for d in in_window if not mobile_not_judged(d)]
        if not judged:
            return not_measured(key, "None of the " + str(len(managed)) + " enrolled devices is left to judge: "
                                + str(len(stale)) + " did not sync with ESET within " + str(WINDOW_DAYS)
                                + " days (staleSensorCount) and " + str(len(mobile_skipped))
                                + " are mobile devices with no active ESET product.",
                                validation, {"enrolledDevices": len(managed), "stale": len(stale),
                                             "mobileNotJudged": len(mobile_skipped)})
        required = [d for d in judged if status_of(d) == STATUS_REQUIRED]
        recommended = [d for d in judged if status_of(d) == STATUS_RECOMMENDED]
        unreadable = [d for d in judged if status_of(d) not in [STATUS_OK, STATUS_RECOMMENDED, STATUS_REQUIRED]]
        no_product = [d for d in judged if status_of(d) in [STATUS_OK, STATUS_RECOMMENDED] and not has_product(d)]
        muted = [d for d in judged if d.get("isMuted") is True]
        scope = (str(len(judged)) + " enrolled devices that synced within " + str(WINDOW_DAYS)
                 + " days (" + str(len(stale)) + " stale devices not judged)")
        summary = {"enrolledDevices": len(managed), "judgedDevices": len(judged), "attentionRequired": len(required),
                   "attentionRecommended": len(recommended), "unreadableStatus": len(unreadable),
                   "noActiveProduct": len(no_product), "mobileNotJudged": len(mobile_skipped),
                   "muted": len(muted), "stale": len(stale)}
        if not required and (unreadable or no_product):
            unproven = unreadable + no_product
            return not_measured(key, str(len(unproven)) + " of " + scope + " carry no readable ESET functionality "
                                "status or no active ESET product (" + listed(unproven)
                                + "), so protection cannot be shown on every device.",
                                validation, summary)
        enabled = len(required) == 0
        findings = []
        if recommended:
            findings.append(str(len(recommended)) + " devices are ESET 'attention recommended' (non-critical issues): "
                            + listed(recommended))
        if muted:
            findings.append(str(len(muted)) + " judged devices are muted in ESET PROTECT: " + listed(muted))
        if required and unreadable:
            findings.append(str(len(unreadable)) + " devices carry no readable functionality status: " + listed(unreadable))
        if required and no_product:
            findings.append(str(len(no_product)) + " devices have no active ESET product: " + listed(no_product))
        if mobile_skipped:
            findings.append(str(len(mobile_skipped)) + " mobile devices with no active ESET product were not judged: "
                            + listed(mobile_skipped))
        healthy = len(judged) - len(required) - len(unreadable) - len(no_product)
        return create_response(
            result={key: enabled, "judgedDevices": len(judged), "healthyDevices": healthy,
                    "attentionRequiredDevices": len(required), "attentionRecommendedDevices": len(recommended),
                    "staleSensorCount": len(stale), "enrolledDevices": len(managed), "windowDays": WINDOW_DAYS,
                    "newestSync": newest.isoformat() if newest is not None else None},
            validation=validation,
            pass_reasons=["Every one of the " + scope + " has an active ESET product and none reports an ESET 'attention required' (critical) issue."] if enabled else [],
            fail_reasons=[] if enabled else [str(len(required)) + " of " + scope
                                             + " report ESET 'attention required' (critical issues): " + listed(required)],
            recommendations=[] if enabled else ["Open these devices in ESET PROTECT, resolve the critical protection "
                                                "issues shown under Detections and Problems, and confirm the status clears."],
            additional_findings=findings,
            input_summary=summary,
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
