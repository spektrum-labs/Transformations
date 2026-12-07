"""
Transformation: isASMEnabled
Vendor: Project Discovery (Nuclei, run by Spektrum)  |  Category: Attack Surface Management
Evaluates: Whether external attack surface discovery and scanning ran for the passport domain.

Input: the runParallelASMScan response the noCriticalFindings workflow already fetches (subfinder discovery of the
passport domain, then nuclei critical-severity templates across up to 25 discovered hosts). No extra scan.
Fails closed: a scan that did not complete, scanned zero hosts, or reports a failed host or an error returns
None (Not evaluated) with the reason in dataCollection.errors, never False. So does a scan whose subdomain discovery
did not complete (discoveryStatus error, timeout, partial) and one where more resolving hosts did not answer than
the coverage gate's ceiling allows; within the ceiling the pass reason names them. The host cap alone does not.
"""

import json
from datetime import datetime


def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for step in range(3):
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
                    recommendations=None, input_summary=None, transformation_errors=None,
                    api_errors=None, additional_findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error" if (api_errors or []) else "success", "errors": api_errors or []},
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
                "transformationId": "isASMEnabled",
                "vendor": "Project Discovery",
                "category": "Attack Surface Management"
            }
        }
    }


# --- coverage gate --------------------------------------------------------------------------------------
# One gate for every ProjectDiscovery transform. Each file carries the parts it calls, and every part is identical
# in every file that carries it (test_coverage_gate_drift.py compares each function and constant): edit all copies
# together.
#
# scan_problem: the scan did not complete or its body is not intact, so nothing was measured (None). The Integration
# Service answers a scan it has no result for as {"status": "error", "reason": "<code>", "message": ...}:
# asm_scan_in_progress (a scan is still running), asm_scan_retry_backoff (the last scan produced nothing usable, so
# no new scan was started), asm_scan_shared_no_result and asm_scan_max_duration_exceeded. The code is passed on as
# dataCollection.errorCode, so a reader can tell a scan that is still running from a broken integration. An error
# reply measured nothing, so the criterion is None (Not evaluated), never False, whatever the reason: an asm_scan_
# code, any other code, no reason, or a reason that is not a plain code (that one is dropped, and the text stays
# generic).
#
# coverage_gap: why a zero on a completed scan is still not evidence (the scan is partial), else None. A partial
# scan with no finding is None; a finding on it is still real, so the key fails on it (a lower bound). Causes:
#   * the host cap: more hosts discovered than scanned (domainsCapped, or domainsScanned < totalDiscovered);
#   * subdomain discovery that did not complete (discoveryStatus error, timeout or partial, or a value this gate
#     does not know): the discovered surface is itself incomplete, so no exclusion can make the scan whole. No
#     discoveryStatus (a body stored before the Integration Service reported it), ok and empty (passive discovery
#     can legitimately find nothing) read as before;
#   * hosts left unscanned past the ceiling (below).
# Unscanned hosts. A domainResults host "unresponsive" with reason no_address has no A/AAAA record: there is
# nothing to scan, and it is not counted. Any other unresponsive host (no_answer: it resolved but nothing answered
# on 443 or 80; any other reason; no reason) was not scanned. The Integration Service also lists hosts whose scan
# batches failed under unresponsiveHosts, each with the reason of its latest failure and consecutiveTimeouts
# (failed runs, at least a nightly apart); one that failed on CHRONIC_AFTER_FAILURES consecutive runs and timed out
# on the latest is excluded from the surface evaluated. Together the unanswered and excluded hosts may be at most
# MAX_EXCLUDED_PERCENT of the hosts that resolved (domainResults rows other than no_address, plus the excluded
# hosts) (one always allowed; the Integration Service's own unresponsive ceiling: past it the gap is the
# scanner's, the network's or a deliberate blackhole) and at least one host must
# have answered. Within that the result stands and the reasons name the hosts; past it the scan is partial. A
# capped scan whose gap is exactly its excluded hosts (no other failed host, domainResults a list of unique hosts
# whose length is the scanned count, scanned + excluded == discovered, not cut short by its time limit) is
# evaluated on the hosts scanned. The entry's retried flag is not read: the Integration Service also sets it when a
# continuation ran out or added nothing storable, so it is not evidence of a second observed failure.
CHRONIC_AFTER_FAILURES = 2
MAX_EXCLUDED_PERCENT = 10
EXCLUDABLE_REASON = "scan_timed_out"
NO_ADDRESS_REASON = "no_address"
DISCOVERY_COMPLETE = ("ok", "empty")
DISCOVERY_INCOMPLETE = ("error", "timeout", "partial")
NAMED_HOSTS = 10
HOST_NAME_MAX = 253
SCAN_REASON_MAX_LENGTH = 60
SCAN_REASON_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789_"
SCAN_REASON_TEXT = {
    "asm_scan_in_progress": "the scan is still running; its result is read on the next evaluation",
    "asm_scan_retry_backoff": "the last scan produced no usable result, so a new scan has not started yet",
    "asm_scan_shared_no_result": "the scan that was already running produced no usable result",
    "asm_scan_max_duration_exceeded": "the scan ran past its time limit",
}


def to_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def is_true(value):
    """True for a real True and for the stringified forms a stored or replayed body carries ("True", "true")."""
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def scan_reason(data):
    """The reason code of a scan reply that is not a result: a plain lower-case code of at most 60 characters,
    else None (a successful scan, no reason, or a reason that is not a plain code)."""
    if not isinstance(data, dict) or data.get("status") == "success":
        return None
    reason = data.get("reason")
    if not isinstance(reason, str):
        return None
    reason = reason.strip().lower()
    if not reason or len(reason) > SCAN_REASON_MAX_LENGTH:
        return None
    for ch in reason:
        if ch not in SCAN_REASON_CHARS:
            return None
    return reason


def scan_status_problem(status, domain, reason):
    """The error text for a scan reply that is not a result."""
    if reason is None:
        return "Nuclei scan status: " + str(status) + " for " + str(domain)
    if reason.startswith("asm_scan_"):
        return ("Nuclei scan not evaluated (" + reason + "): "
                + SCAN_REASON_TEXT.get(reason, "the scan did not produce a result"))
    return "Nuclei scan status: " + str(status) + " (" + reason + ") for " + str(domain)


def with_error_code(response, error_code):
    """Label a reply with the reason code the Integration Service gave, when it gave one."""
    if error_code:
        response["additionalInfo"]["dataCollection"]["errorCode"] = error_code
    return response


def scan_problem(data):
    """None when the scan completed across at least one host with no failed host, no error and an intact
    findings list; else the reason."""
    if not isinstance(data, dict):
        return "No scan data"
    domain = data.get("primaryDomain") or data.get("domain") or "unknown"
    status = data.get("status", "unknown")
    if status != "success" or is_true(data.get("error")):
        return scan_status_problem(status, domain, scan_reason(data))
    scanned = to_int(data.get("domainsScanned"))
    if scanned is None or scanned <= 0:
        return "Nuclei scanned zero hosts for " + str(domain)
    templates = to_int(data.get("templatesScanned"))
    if templates is None or templates <= 0:
        return "Nuclei ran zero templates for " + str(domain)
    if "domainsResponsive" in data:
        responsive = to_int(data.get("domainsResponsive"))
        if responsive is None or responsive <= 0:
            return ("Nuclei reached no host of " + str(domain) + ": " + str(data.get("domainsUnresponsive"))
                    + " of " + str(scanned) + " unresponsive and the rest errored")
    failed = [r.get("domain", "unknown") for r in (data.get("domainResults") or [])
              if isinstance(r, dict) and r.get("status") not in ("success", "unresponsive")]
    errors = data.get("errors") or []
    if failed or errors:
        return "Nuclei scan failed for " + str(max(len(failed), len(errors))) + " host(s) of " + str(domain)
    findings = data.get("findings")
    if not isinstance(findings, list):
        return "Nuclei scan for " + str(domain) + " carries no findings list"
    if any(not isinstance(f, dict) for f in findings):
        return "Nuclei findings list for " + str(domain) + " holds an entry that is not a finding object"
    total = to_int(data.get("total"))
    if total is None or total != len(findings):
        return ("Nuclei findings list for " + str(domain) + " is truncated or inconsistent: " + str(len(findings))
                + " finding(s) against a total of " + str(data.get("total")))
    return None


def host_name(host):
    """A non-empty, length-bounded host name from an unresponsiveHosts entry, else None."""
    if not isinstance(host, dict):
        return None
    name = host.get("domain")
    if not isinstance(name, str):
        return None
    name = name.strip()
    return name[:HOST_NAME_MAX] if name else None


def scanned_domains(data):
    """The host names domainResults accounts for."""
    out = set()
    for r in data.get("domainResults") or []:
        if isinstance(r, dict) and isinstance(r.get("domain"), str) and r.get("domain").strip():
            out.add(r["domain"].strip()[:HOST_NAME_MAX])
    return out


def unresponsive_hosts(data):
    """(excluded, pending, unexplained): the hosts the Integration Service lists under unresponsiveHosts.

    excluded: unique names that failed on CHRONIC_AFTER_FAILURES consecutive runs (IS counts timed-out and
    errored batches together) and timed out on the latest (reason scan_timed_out), and that domainResults
    does not also account for. pending: every other named host (a first failure, a host whose latest failure
    was a scan_error, a host that is also in domainResults). unexplained: entries with no usable host name;
    they explain no part of the gap, so the surface rule fails. A name listed twice is kept once, on its
    first listing (IS never emits duplicates; the dedupe is defensive)."""
    excluded = []
    pending = []
    unexplained = 0
    seen = set()
    scanned = scanned_domains(data)
    hosts = data.get("unresponsiveHosts")
    for host in hosts if isinstance(hosts, list) else []:
        name = host_name(host)
        if name is None:
            unexplained += 1
            continue
        if name in seen:
            continue
        seen.add(name)
        failures = to_int(host.get("consecutiveTimeouts")) or 0
        timed_out = str(host.get("reason") or "").strip() == EXCLUDABLE_REASON
        if failures >= CHRONIC_AFTER_FAILURES and timed_out and name not in scanned:
            excluded.append(name)
        else:
            pending.append(name)
    return excluded, pending, unexplained


def unanswered_hosts(data):
    """The domainResults hosts reported unresponsive for any reason but no_address (no_answer, another reason, or
    none): each resolved, or may have, and nothing on it was scanned."""
    out = []
    results = data.get("domainResults")
    for r in results if isinstance(results, list) else []:
        if (isinstance(r, dict) and r.get("status") == "unresponsive"
                and str(r.get("reason") or "").strip() != NO_ADDRESS_REASON):
            name = r.get("domain")
            out.append(name.strip()[:HOST_NAME_MAX] if isinstance(name, str) and name.strip() else "(unnamed host)")
    return out


def excluded_allowed(discovered):
    """How many of ``discovered`` hosts may be left unscanned (MAX_EXCLUDED_PERCENT; at least one)."""
    return max(1, discovered * MAX_EXCLUDED_PERCENT // 100)


def named(hosts):
    shown = ", ".join(hosts[:NAMED_HOSTS])
    return shown + (" and " + str(len(hosts) - NAMED_HOSTS) + " more" if len(hosts) > NAMED_HOSTS else "")


def discovery_problem(data):
    """Why subdomain discovery is known not to have completed, else None: discoveryStatus error, timeout or
    partial, or a value this gate does not know (fail closed). No discoveryStatus, ok and empty read as before."""
    status = data.get("discoveryStatus")
    if status is None:
        return None
    label = str(status).strip().lower()
    if label in DISCOVERY_COMPLETE:
        return None
    if label not in DISCOVERY_INCOMPLETE:
        label = "unrecognised status"
    return ("Subdomain discovery of " + str(data.get("primaryDomain") or data.get("domain") or "unknown")
            + " did not complete (" + label + "): the scan covered only the " + str(data.get("totalDiscovered"))
            + " host(s) discovery returned, not every host in scope")


def unanswered_problem(data, excluded):
    """(partial, note) for the unanswered hosts (unanswered_hosts), counted with the ``excluded`` hosts:
    (None, None) when there are none; (None, note) when together they are at most excluded_allowed of the
    resolving hosts and at least one host answered, so the result stands; else (partial, None)."""
    unanswered = unanswered_hosts(data)
    if not unanswered:
        return None, None
    domain = str(data.get("primaryDomain") or data.get("domain") or "unknown")
    line = (str(len(unanswered)) + " resolving host(s) of " + domain + " did not answer on ports 443/80 and "
            + "were not scanned: " + named(unanswered))
    answered = [r for r in data.get("domainResults") if isinstance(r, dict) and r.get("status") != "unresponsive"]
    if not answered:
        return line + "; no host answered, so nothing was scanned", None
    discovered = to_int(data.get("totalDiscovered"))
    if discovered is None or discovered <= 0:
        return line + "; the scan reports no discovered-host count, so the share left unscanned is unknown", None
    unscanned = len(unanswered) + len(excluded)
    # The ceiling is a share of the hosts that resolved: no_address names and hosts past a cap are not a larger allowance.
    reachable = len([r for r in data.get("domainResults") if isinstance(r, dict)
                     and not (r.get("status") == "unresponsive" and str(r.get("reason") or "").strip() == NO_ADDRESS_REASON)]) + len(excluded)
    if unscanned > excluded_allowed(reachable):
        return (line + ("; with " + str(len(excluded)) + " host(s) excluded after repeated timeouts, " if excluded
                        else "; ") + str(unscanned) + " of " + str(reachable) + " resolving host(s) were not scanned, more than the "
                + str(excluded_allowed(reachable)) + " a scan may leave out"), None
    return None, line
# --- end coverage gate ----------------------------------------------------------------------------------


def finding_severity(finding):
    info = finding.get("info") if isinstance(finding, dict) else None
    sev = info.get("severity") if isinstance(info, dict) else None
    if not sev and isinstance(finding, dict):
        sev = finding.get("severity")
    return str(sev or "").lower()


def finding_tags(finding):
    info = finding.get("info") if isinstance(finding, dict) else None
    tags = info.get("tags") if isinstance(info, dict) else None
    if isinstance(tags, str):
        tags = tags.split(",")
    if not isinstance(tags, list):
        return []
    return [str(t).strip().lower() for t in tags]


def finding_name(finding):
    info = finding.get("info") if isinstance(finding, dict) else None
    name = info.get("name") if isinstance(info, dict) else None
    return str(name or finding.get("template-id") or "Unknown") if isinstance(finding, dict) else "Unknown"


def transform(input):
    criteriaKey = "isASMEnabled"
    try:
        if isinstance(input, str):
            input = json.loads(input)
        elif isinstance(input, bytes):
            input = json.loads(input.decode("utf-8"))
        data, validation = extract_input(input)
        if validation.get("status") == "failed":
            reason = "Input validation failed: the scan response did not match its schema, so the answer is unknown"
            return create_response(result={criteriaKey: None}, validation=validation, api_errors=[reason],
                                   fail_reasons=[reason])
        # Not evaluated: a scan that did not complete, a subdomain discovery that did not complete, or more
        # resolving hosts that did not answer than the ceiling allows. The host cap alone is not a gap here: a
        # capped scan still shows discovery and scanning ran.
        problem = scan_problem(data) or discovery_problem(data)
        unanswered_note = None
        if not problem:
            problem, unanswered_note = unanswered_problem(data, unresponsive_hosts(data)[0])
        domain = (data.get("primaryDomain") or data.get("domain") or "unknown") if isinstance(data, dict) else "unknown"
        summary = {"domain": domain,
                   "domainsScanned": to_int(data.get("domainsScanned")) if isinstance(data, dict) else None,
                   "templatesScanned": to_int(data.get("templatesScanned")) if isinstance(data, dict) else None}
        if problem:
            return with_error_code(
                create_response(result={criteriaKey: None}, validation=validation, api_errors=[problem],
                                fail_reasons=[problem], input_summary=summary),
                scan_reason(data))
        findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
        discovered = to_int(data.get("totalDiscovered"))
        scanned = to_int(data.get("domainsScanned"))
        extra = {"hostsDiscovered": discovered, "hostsScanned": scanned,
                 "templatesScanned": to_int(data.get("templatesScanned")), "scannedAt": data.get("timestamp")}
        return create_response(
            result=dict([(criteriaKey, True)] + list(extra.items())), validation=validation,
            pass_reasons=["Subdomain discovery and nuclei scan completed for " + str(domain) + ": "
                          + str(scanned) + " host(s) scanned of " + str(discovered) + " discovered"]
            + ([unanswered_note] if unanswered_note else []),
            input_summary=summary)
    except Exception as e:
        reason = "Transformation error, so the answer is unknown: " + str(e)
        return create_response(result={criteriaKey: None},
                               validation={"status": "error", "errors": [], "warnings": []},
                               api_errors=[reason], transformation_errors=[str(e)], fail_reasons=[reason])
