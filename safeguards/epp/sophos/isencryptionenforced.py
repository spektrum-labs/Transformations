"""
Transformation: isEncryptionEnforced
Vendor: Sophos Central (Device Encryption)  |  Category: Endpoint Security
Method: getEndpoints (GET /endpoint/v1/endpoints)

Sophos reports per-computer disk encryption in endpoint.encryption:
  {"volumes": [{"volumeId", "status"}], "overallStatus"}
Volume statuses measured on 174 live endpoints across two production tenants on
2026-09-24: "encrypted", "notEncrypted", "suspended", "notSupported"; computers not
managed by Sophos Device Encryption carry no encryption block, or an empty volume list.

Scope is workstations (type == "computer"): the requirement is encryption of data on
media that leaves the building, which is laptops and desktops, not servers. Only
computers seen within 15 days of the newest lastSeenAt in the response are judged.

A computer counts as encrypted only when every volume Sophos reports on it is "encrypted"; a
"notSupported" volume is not encrypted (the volume object has no removable or recovery flag to
set it aside). A computer with no encryption report at all is unreported: it may be encrypted by
other means, but Sophos says nothing either way, and it is counted separately
(encryptionNotReportedCount). Old records of a re-imaged computer (same hostname and a shared
hardware MAC address) are first reduced to the newest lastSeenAt.

Verdict: true only when every active computer reports encrypted. false when any computer reports
unencrypted. Otherwise, if any computer is unreported (or none is active, or all are stale), None
(not evaluated, dataCollection error). encryptedPercentage is over all active computers.
The requirement token compares isEquals true.
"""
import json
from datetime import datetime, timedelta


ACTIVE_WINDOW_DAYS = 15

def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for attempt in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), (dict, list)):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped or not isinstance(data, dict):
                break
    return data, {"status": "unknown", "errors": [], "warnings": ["Legacy input format"]}


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, transformation_errors=None,
                    api_errors=None, additional_findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if (api_errors or []) else "success", "errors": api_errors or []},
            "validation": {"status": validation.get("status", "unknown"), "errors": validation.get("errors", []), "warnings": validation.get("warnings", [])},
            "transformation": {"status": "error" if (transformation_errors or []) else "success", "errors": transformation_errors or [], "inputSummary": input_summary or {}},
            "evaluation": {"passReasons": pass_reasons or [], "failReasons": fail_reasons or [], "recommendations": recommendations or [], "additionalFindings": additional_findings or []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "1.0", "transformationId": "isEncryptionEnforced", "vendor": "Sophos", "category": "Endpoint Security"}
        }
    }


def endpoint_items(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        items = data.get("items")
        if isinstance(items, list):
            return items
    return None


def api_error_message(data):
    if isinstance(data, dict) and (data.get("error") is True or str(data.get("error")).lower() == "true"):
        return str(data.get("errorMessage") or data.get("message") or "Sophos API returned an error")
    return None


def parse_seen(value):
    try:
        # strptime imports _strptime, which the Token-Service sandbox refuses.
        return datetime.fromisoformat(str(value)[:19])
    except Exception:
        return None


GENERIC_HOSTNAMES = ("localhost", "unknown", "default")


def mac_addresses(endpoint):
    """The record's hardware MAC addresses as 12 lowercase hex digits.

    Left out: unreadable values, all-zero, and multicast or locally administered addresses
    (virtual, VPN and randomised adapters), which can repeat on different machines.
    """
    macs = endpoint.get("macAddresses")
    found = set()
    if not isinstance(macs, list):
        return found
    for mac in macs:
        digits = "".join(c for c in str(mac).lower() if c in "0123456789abcdef")
        if len(digits) != 12 or digits == "000000000000" or int(digits[:2], 16) & 3:
            continue
        found.add(digits)
    return found


def dedupe_endpoints(items):
    """Merge records of one re-imaged machine, keeping the newest lastSeenAt.

    A re-imaged machine leaves its old record behind; counting both double-counts it and lets
    the old record's stale agent fail it. Two records are the same machine only when the
    hostname (case-insensitive) and type match AND they share a hardware MAC address (see
    mac_addresses). Same hostname without a shared MAC is two machines, and both are counted.
    Returns (kept, duplicates_dropped, dropped_hostnames: first 20). Never merged: a record with
    no hostname, a generic one (localhost, unknown, default), or no usable MAC, and every record
    of a merge set when any of them has a missing or unreadable lastSeenAt (there is no way to
    say which is newest). A tie on lastSeenAt goes to the greater id.
    """
    endpoints = [e for e in items if isinstance(e, dict)]
    groups = {}
    for index, endpoint in enumerate(endpoints):
        host = str(endpoint.get("hostname") or "").strip().lower()
        macs = mac_addresses(endpoint)
        if not host or host in GENERIC_HOSTNAMES or not macs:
            continue
        key = (host, str(endpoint.get("type") or "").strip().lower())
        # Join every merge set of this hostname that shares a MAC with this record.
        merged_indexes = [index]
        merged_macs = macs
        rest = []
        for indexes, seen_macs in groups.get(key, []):
            if seen_macs & macs:
                merged_indexes = merged_indexes + indexes
                merged_macs = merged_macs | seen_macs
            else:
                rest.append((indexes, seen_macs))
        groups[key] = rest + [(merged_indexes, merged_macs)]
    dropped = {}
    for merge_sets in groups.values():
        for indexes, set_macs in merge_sets:
            if len(indexes) < 2:
                continue
            times = [parse_seen(endpoints[i].get("lastSeenAt")) for i in indexes]
            if None in times:
                continue
            best = 0
            for n in range(1, len(indexes)):
                this_id = str(endpoints[indexes[n]].get("id") or "")
                best_id = str(endpoints[indexes[best]].get("id") or "")
                if times[n] > times[best] or (times[n] == times[best] and this_id > best_id):
                    best = n
            for n in range(len(indexes)):
                if n != best:
                    dropped[indexes[n]] = True
    kept = [e for i, e in enumerate(endpoints) if i not in dropped]
    hosts = sorted({str(endpoints[i].get("hostname")).strip() for i in dropped})[:20]
    return kept, len(dropped), hosts


def active_endpoints(items):
    """Split endpoints into (active, stale_count) using the newest lastSeenAt as the clock."""
    endpoints = [e for e in items if isinstance(e, dict)]
    seen = [parse_seen(e.get("lastSeenAt")) for e in endpoints]
    known = [s for s in seen if s is not None]
    if not known:
        return endpoints, 0
    cutoff = max(known) - timedelta(days=ACTIVE_WINDOW_DAYS)
    wall_cutoff = datetime.utcnow() - timedelta(days=ACTIVE_WINDOW_DAYS)
    if max(known) < wall_cutoff:
        # Dark fleet: the newest check-in is itself older than the window, so every endpoint is stale.
        cutoff = wall_cutoff
    active = []
    stale = 0
    for endpoint, when in zip(endpoints, seen):
        if when is not None and when < cutoff:
            stale = stale + 1
        else:
            active.append(endpoint)
    return active, stale




def encryption_state(endpoint):
    """Return "encrypted", "notEncrypted" or "unreported" for one computer.

    A volume Sophos marks notSupported is not encrypted: the Sophos volume object carries no
    flag that marks it as a non-system (removable or recovery) volume, so it cannot be set aside.
    """
    volumes = (endpoint.get("encryption") or {}).get("volumes") or []
    volumes = [v for v in volumes if isinstance(v, dict)]
    if not volumes:
        return "unreported"
    if all(v.get("status") == "encrypted" for v in volumes):
        return "encrypted"
    return "notEncrypted"


def transform(input):
    criteriaKey = "isEncryptionEnforced"
    try:
        if isinstance(input, str):
            input = json.loads(input)
        elif isinstance(input, bytes):
            input = json.loads(input.decode("utf-8"))

        data, validation = extract_input(input)
        if validation.get("status") == "failed":
            return create_response(result={criteriaKey: False}, validation=validation,
                                   fail_reasons=["Input validation failed"])

        error = api_error_message(data)
        items = endpoint_items(data)
        if error or items is None:
            reason = error or "Endpoints response not recognised - no items list present"
            return create_response(result={criteriaKey: False}, validation=validation,
                                   api_errors=[reason], fail_reasons=[reason],
                                   recommendations=["Verify the Sophos endpoints API (/endpoint/v1/endpoints) is reachable for this tenant"])

        items, duplicates, duplicate_hosts = dedupe_endpoints(items)

        active, stale = active_endpoints(items)
        if not active and stale:
            reason = f"Not evaluated: all {stale} endpoint(s) are stale (not seen within {ACTIVE_WINDOW_DAYS} days), so nothing current can be judged"
            return create_response(result={criteriaKey: None, "staleEndpointsExcluded": stale, "duplicateEndpointsExcluded": duplicates, "duplicateHostnamesExcluded": duplicate_hosts},
                                   validation=validation, api_errors=[reason], fail_reasons=[reason],
                                   recommendations=["Confirm Sophos endpoints are checking in to Sophos Central"])
        computers = [e for e in active if e.get("type") == "computer"]
        encrypted = []
        not_encrypted = []
        unreported = []
        for endpoint in computers:
            host = endpoint.get("hostname") or endpoint.get("id") or "unknown"
            state = encryption_state(endpoint)
            if state == "encrypted":
                encrypted.append(host)
            elif state == "notEncrypted":
                not_encrypted.append(host)
            else:
                unreported.append(host)
        judged = len(encrypted) + len(not_encrypted)
        pct = round((len(encrypted) / len(computers)) * 100) if computers else 0
        # Pass needs every active computer reported encrypted. Any reported unencrypted computer is a
        # real fail. Otherwise a computer with no report proves nothing, and the verdict cannot be
        # true: it is None (not evaluated).
        if not computers:
            value = None
        elif not_encrypted:
            value = False
        elif unreported:
            value = None
        else:
            value = True

        summary = {
            "activeComputers": len(computers),
            "judgedComputers": judged,
            "encryptedComputers": len(encrypted),
            "encryptedPercentage": pct,
            "notEncryptedComputers": not_encrypted[:20],
            "encryptionNotReportedComputers": unreported[:20],
            "encryptionNotReportedCount": len(unreported),
            "staleEndpointsExcluded": stale,
            "duplicateEndpointsExcluded": duplicates, "duplicateHostnamesExcluded": duplicate_hosts,
        }
        pass_reasons = []
        fail_reasons = []
        recommendations = []
        api_errors = []
        if not computers:
            reason = "Not evaluated: no active computer was returned, so disk encryption could not be confirmed"
            api_errors.append(reason)
            fail_reasons.append(reason)
            recommendations.append("Check that the Sophos Central credential can read endpoints")
        elif not_encrypted:
            fail_reasons.append(f"Sophos reports unencrypted, suspended or notSupported volumes on {len(not_encrypted)} of {len(computers)} active computer(s)")
            recommendations.append("Complete or resume disk encryption on: " + ", ".join(str(h) for h in not_encrypted[:20]))
            if unreported:
                fail_reasons.append(f"{len(unreported)} more report no encryption status")
        elif unreported:
            reason = (f"Not evaluated: Sophos reports no encryption status for {len(unreported)} of "
                      f"{len(computers)} active computer(s), so encryption is not proven for every computer")
            api_errors.append(reason)
            fail_reasons.append(reason)
            recommendations.append("Provide disk encryption evidence from the tool that manages it, or manage encryption with Sophos Device Encryption")
        else:
            pass_reasons.append(f"Sophos reports every volume encrypted on all {len(computers)} active computer(s)")

        return create_response(result={criteriaKey: value, **summary}, validation=validation,
                               pass_reasons=pass_reasons, fail_reasons=fail_reasons,
                               recommendations=recommendations, api_errors=api_errors,
                               input_summary={criteriaKey: value, **summary})
    except Exception as e:
        return create_response(result={criteriaKey: False},
                               validation={"status": "error", "errors": [], "warnings": []},
                               transformation_errors=[str(e)], fail_reasons=[f"Transformation error: {str(e)}"])
