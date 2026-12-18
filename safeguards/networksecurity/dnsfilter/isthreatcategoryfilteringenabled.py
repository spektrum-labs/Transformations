"""Transformation: isThreatCategoryFilteringEnabled
Vendor: DNSFilter
Category: Secure Web Gateways / Threat Protection

Passes when every DNSFilter policy that is IN USE (attached to a network, roaming client, schedule,
collection, clientless deployment or policy IP) blocks the core threat categories: Malware, Phishing and Botnet.
An allow-list-only policy resolves nothing outside its allow list, so it counts as enforcing. A live
policy attached to nothing filters no traffic and is not judged.

Reads GET /v1/policies?organization_id=...&include_global_policies=true (Integration-Service method
getPolicies). The body is JSON:API: {"data": [{"id", "type": "policies", "attributes": {...}, "relationships": {...}}], "links": {...}};
the workflow stores it under the output key `policies` so Token-Service's preprocessing keeps `links` (a bare list and a raw
`data` body are read too). Completeness is proven, not assumed: the integration follows `links.next` up to a page cap and
reports whether it read to the last page (`paginationStats.policies.paginationTruncated`, beside the `policies` key); only a
report of False proves the merged list complete. A cut-off read, a next link or next-page marker, a missing report in the
workflow shape, a raw body with no `links` object, or a bare list as long as the page size (1500) is not evaluated. Vendor-global (shared) policies are
judged against the same bar when attached, but they never make a result True or count as in use: a
failing attached one is not measured (its relationships can list other organizations' attachments), and
when only shared policies are attached the answer is not measured; an unattached one is left out. A policy with a
non-null `policy_ip_id` is in use. A policy that does not say what it is attached to is not judged: not measured. `attributes.blacklist_categories`
holds category ids (GET /v1/categories); the ids this check requires are named in THREAT_CATEGORY_IDS.

One in-use policy that lacks a required category is a False. When every live policy is attached to
nothing the answer is False too (no policy filters any traffic). A body with no readable policy list,
an empty list, only deleted policies, an in-use policy this check cannot read (when none of the others
already fails), or records from more than one organization is not measured (None with a dataCollection
error).

Not-measured results word their failReason and recommendation by cause (nothing to measure, a refused request, an unknown
organisation, a transient failure, an unexpected format, more than one organisation); only a transient failure tells the
customer to run the check again. The cause changes wording only, never a value.

Runs in Token-Service's RestrictedPython sandbox: no map(), no names starting with `_`.
"""

import json
from datetime import datetime

CRITERIA_KEY = "isThreatCategoryFilteringEnabled"

# Decision for the platform owner: the categories an in-use policy must block. Ids are DNSFilter's
# (GET /v1/categories); Malicious Domain Protection (76), Cryptomining (55), Suspicious & Deceptive (83)
# and the newly-registered-domain categories are deliberately not required.
THREAT_CATEGORY_IDS = {66: "Malware", 52: "Phishing", 54: "Botnet"}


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


# Relationships that show a policy is attached to something: a network, a roaming client, a schedule...
USAGE_RELATIONSHIPS = ("networks", "mac_addresses", "scheduled_policies", "network_subnets",
                       "user_agents", "agent_local_users", "collections")


def policies_of(data):
    """The policy list: the body itself, or its `data` / `policies` list for a raw body. None when absent."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("data", "policies"):
            if isinstance(data.get(key), list):
                return data[key]
    return None


def attributes_of(policy):
    """A policy's fields: under `attributes` (JSON:API), or the policy itself when already flattened."""
    if not isinstance(policy, dict):
        return None
    attributes = policy.get("attributes")
    return attributes if isinstance(attributes, dict) else policy


def organization_of(policy):
    """The organization a policy belongs to, as text, or None when the record does not say."""
    if not isinstance(policy, dict):
        return None
    relationships = policy.get("relationships")
    if isinstance(relationships, dict):
        organization = relationships.get("organization")
        if isinstance(organization, dict) and isinstance(organization.get("data"), dict):
            found = organization["data"].get("id")
            if found is not None and not isinstance(found, bool):
                return str(found)
    attributes = attributes_of(policy)
    if isinstance(attributes, dict):
        found = attributes.get("organization_id")
        if found is not None and not isinstance(found, bool):
            return str(found)
    return None


def category_ids(attributes):
    """The policy's blocked category ids as a set of ints, or None when the list is missing or odd."""
    categories = attributes.get("blacklist_categories")
    if not isinstance(categories, list):
        return None
    found = set()
    for category in categories:
        if isinstance(category, bool):
            return None
        if isinstance(category, int):
            found.add(category)
        elif isinstance(category, str) and category.strip().isdigit():
            found.add(int(category.strip()))
        else:
            return None
    return found


def is_in_use(policy):
    """True when the policy is attached to something (a network, client, schedule, collection, clientless
    deployment, or a policy IP); False when the record shows it is attached to nothing; None when the record
    does not say (no relationships object, none of the usage relationships, or an unrecognised relationship that carries
    members), so the caller refuses to judge it.
    policy_ip_id and clientless_count can only show an attachment; they never show its absence."""
    if not isinstance(policy, dict):
        return None
    relationships = policy.get("relationships")
    attributes = attributes_of(policy)
    if isinstance(attributes, dict):
        if attributes.get("policy_ip_id") is not None:
            return True
        clientless = attributes.get("clientless_count")
        if isinstance(clientless, int) and not isinstance(clientless, bool) and clientless > 0:
            return True
    if not isinstance(relationships, dict):
        return None  # policy_ip_id / clientless_count alone never show "attached to nothing"
    known = False
    for key in USAGE_RELATIONSHIPS:
        holder = relationships.get(key)
        members = holder.get("data") if isinstance(holder, dict) else None
        if isinstance(members, list):
            known = True
            if len(members) > 0:
                return True
    # A relationship this check does not know that carries members might be an attachment: never read the
    # policy as unattached around it (fail safe: not measured). Only `organization` is known to be no attachment.
    for key in relationships:
        if key in USAGE_RELATIONSHIPS or key == "organization":
            continue
        holder = relationships.get(key)
        members = holder.get("data") if isinstance(holder, dict) else None
        if (isinstance(members, list) and len(members) > 0) or isinstance(members, dict):
            return None
    return False if known else None


PAGE_SIZE = 1500  # the page size the definition asks for (page[size]=1500); also the bare-list fallback marker


def paging_report(outer):
    """The engine's paging report for the policies step (the step sets reportPagination): True when the read was cut
    off (maxPages reached, or a next link it would not follow), False when it read to the last page, None when the
    build gave no report. Lives beside the `policies` key in the workflow output."""
    if not isinstance(outer, dict):
        return None
    if outer.get("paginationTruncated") is True:
        return True
    stats = outer.get("paginationStats")
    entry = stats.get("policies") if isinstance(stats, dict) else None
    flag = entry.get("paginationTruncated") if isinstance(entry, dict) else None
    if flag is True:
        return True
    if flag is False:
        return False
    return None


def more_pages_reason(data, count, report=None, wrapped=False):
    """Why the policy list may not be complete, or None when it is proven to be the whole list.
    Any positive marker wins: the paging report says truncated, a next link or a next-page / multi-page marker in the
    body. Completeness is then PROVEN, never assumed:
    - the workflow shape (`policies` key, engine-merged pages) needs the paging report to say False; the merged body's
      `links.next` is cleared by the merge, so the report is the proof and its absence is not complete;
    - a raw JSON:API body (`data` + `links`, no report) needs its `links` object, with no next;
    - a bare list (Token-Service strips `data`) has no marker at all, so a list as long as the page size is refused."""
    if report is True:
        return "the integration stopped before the last page (paging report: truncated)"
    if isinstance(data, dict):
        links = data.get("links")
        if isinstance(links, dict) and links.get("next"):
            return "links.next points to another page"
        meta = data.get("meta")
        if isinstance(meta, dict):
            for key in ("next", "next_page", "nextPage"):
                if meta.get(key):
                    return "meta." + key + " points to another page"
            for key in ("total_pages", "totalPages", "last_page", "lastPage"):
                value = meta.get(key)
                if isinstance(value, int) and not isinstance(value, bool) and value > 1:
                    return "meta." + key + " is " + str(value)
        if wrapped:
            if report is None:
                return "the read carries no paging report, so it cannot be shown to be the whole list"
            return None
        if not isinstance(links, dict):
            return "the body carries no links object, so it cannot be shown to be the whole list"
        return None
    if count >= PAGE_SIZE:
        return "the list holds " + str(count) + " policies, a full page of " + str(PAGE_SIZE)
    return None


def attachment_text(policy):
    """What a policy is attached to, as counts only (from relationships, policy_ip_id, clientless_count)."""
    parts = []
    relationships = policy.get("relationships") if isinstance(policy, dict) else None
    if isinstance(relationships, dict):
        labels = (("networks", "networks"), ("user_agents", "roaming clients"), ("scheduled_policies", "schedules"),
                  ("collections", "collections"), ("network_subnets", "subnets"), ("mac_addresses", "MAC addresses"),
                  ("agent_local_users", "local users"))
        for key, label in labels:
            holder = relationships.get(key)
            members = holder.get("data") if isinstance(holder, dict) else None
            if isinstance(members, list) and len(members) > 0:
                parts.append(str(len(members)) + " " + label)
    attributes = attributes_of(policy)
    if isinstance(attributes, dict):
        if attributes.get("policy_ip_id") is not None:
            parts.append("a policy IP")
        clientless = attributes.get("clientless_count")
        if isinstance(clientless, int) and not isinstance(clientless, bool) and clientless > 0:
            parts.append(str(clientless) + " clientless deployments")
    return ", ".join(parts) if parts else "nothing"


def policy_name(policy):
    attributes = attributes_of(policy)
    name = attributes.get("name") if isinstance(attributes, dict) else None
    if not isinstance(name, str) or name.strip() == "":
        return "unnamed"
    return name.strip()[:60]


def bump_count(table, name):
    table[name] = table.get(name, 0) + 1


def listed(lines, limit):
    shown = lines[:limit]
    text = "; ".join(shown)
    if len(lines) > limit:
        text = text + "; and " + str(len(lines) - limit) + " more"
    return text


def read_policies(data):
    """Split a policies body (read with include_global_policies=true). Returns (live, shared, deleted, error, cause).
    `live` are this organization's own live policies. `shared` are vendor-global policies that are attached to
    something or do not say what they are attached to: a global policy's relationships can list OTHER
    organizations' networks, so the caller must not turn a shared policy's failure into this organization's
    False. An unattached global policy filters nothing here and is left out. `error` is a reason string when
    the body cannot be judged: no policy list, an empty list, an error body, or own policies that belong to
    more than one organization (this check grades ONE organization and never aggregates across clients).
    `cause` names why `error` is set (empty_policies, partial, multi_org, auth, transient, ...), so the caller can word it; it is
    None when `error` is None."""
    report = None
    wrapped = False
    if isinstance(data, dict) and isinstance(data.get("policies"), dict):
        report = paging_report(data)  # the engine's paging report sits beside the output key
        wrapped = True
        data = data["policies"]  # the workflow output key
    policies = policies_of(data)
    if policies is None:
        why = vendor_error(data)
        cause = body_cause(data, ("policies", "data"))
        if why is None:
            if isinstance(data, dict):
                why = "body is not a policy list (keys: " + ", ".join(sorted(str(k) for k in data)[:10]) + ")"
            else:
                why = "body is " + ("null" if data is None else "not an object or a list")
        return [], [], 0, "DNSFilter returned no readable policy list: " + why, cause
    if len(policies) == 0:
        return [], [], 0, "DNSFilter returned no readable policy list: the policy list is empty", "empty_policies"
    more = more_pages_reason(data, len(policies), report, wrapped)
    if more is not None:
        return [], [], 0, ("DNSFilter returned only part of the policy list (" + more + "), so the policies cannot be judged as a "
                           "whole and nothing is evaluated; a policy on a page that was not read could fail"), "partial"
    organizations = set()
    for policy in policies:
        attributes = attributes_of(policy)
        if isinstance(attributes, dict) and attributes.get("is_global_policy") is True:
            continue
        found = organization_of(policy)
        if found is not None:
            organizations.add(found)
    if len(organizations) > 1:
        return [], [], 0, ("the policy list spans " + str(len(organizations)) + " organizations; "
                           "this check grades one organization and does not aggregate across clients"), "multi_org"
    live = []
    shared = []
    deleted = 0
    for policy in policies:
        attributes = attributes_of(policy)
        if attributes is None:
            live.append(policy)  # unreadable: kept so the caller can refuse to judge around it
            continue
        if attributes.get("deleted_at"):
            deleted += 1
            continue
        if attributes.get("is_global_policy") is True:
            if is_in_use(policy) is not False:
                shared.append(policy)
            continue
        live.append(policy)
    return live, shared, deleted, None, None


def cause_text(cause):
    """(failReason, recommendation) for a not-measured result; the real cause is worded, a re-run is only for transient."""
    own = "Create a DNSFilter policy of your own that blocks the Malware, Phishing and Botnet categories and attach it to your networks and roaming clients."
    if cause == "empty_policies":
        return ("DNSFilter returned no policies for this organisation, so there is nothing to evaluate", own)
    if cause == "all_deleted":
        return ("Every DNSFilter policy returned is either deleted or an unattached shared policy, so there is nothing to evaluate for this organisation", own)
    if cause == "shared_only":
        return ("The only DNSFilter policies that apply are shared DNSFilter policies, which cannot be tied to this organisation, so this is not evaluated", own)
    if cause == "shared_failing":
        return ("A shared DNSFilter policy that applies does not meet the bar, and shared policies cannot be tied to this organisation, so this is not evaluated",
                "Replace the shared DNSFilter policy on the networks and roaming clients that use it with a policy of your own that blocks the Malware, Phishing and Botnet categories.")
    if cause == "partial":
        return ("Only part of the DNSFilter policy list could be read, so this check is not evaluated rather than judging part of it",
                "No change is needed to your policies; if this keeps appearing, contact Spektrum support.")
    return common_text(cause, "policies")


def transform(input):
    validation = {"status": "unknown", "errors": [], "warnings": []}

    def not_measured(reason, cause, input_summary=None, transformation_errors=None):
        text = cause_text(cause)
        return create_response(
            result={CRITERIA_KEY: None, "totalPolicies": None, "policiesInUse": None, "policiesBlockingThreats": None},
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

        live, shared, deleted, error, error_cause = read_policies(data)
        if error:
            return not_measured(error, error_cause)

        in_use = 0
        blocking = 0
        unreadable = 0
        failing = []          # (policy name, missing categories, attachments) of this organization's own policies in use
        shared_failing = []
        passing_names = []
        idle_names = []       # own policies attached to nothing: not judged
        missing_tally = {}
        for policy in live + shared:
            is_shared = policy in shared
            attributes = attributes_of(policy)
            if attributes is None:
                unreadable += 1
                continue
            used = is_in_use(policy)
            if used is None and not is_shared:
                unreadable += 1  # does not say what it is attached to: not judged, not assumed
                continue
            if used is False:
                if not is_shared:
                    idle_names.append(policy_name(policy))
                continue
            if not is_shared:
                in_use += 1
            categories = category_ids(attributes)
            allow_only = attributes.get("allow_list_only") is True
            if categories is None and not allow_only:
                unreadable += 1
                continue
            missing = []
            if not allow_only:
                for category_id in sorted(THREAT_CATEGORY_IDS):
                    if category_id not in categories:
                        missing.append(THREAT_CATEGORY_IDS[category_id])
            if missing:
                target = shared_failing if is_shared else failing
                target.append((policy_name(policy), missing, attachment_text(policy)))
                if not is_shared:
                    for item in missing:
                        bump_count(missing_tally, item)
            elif not is_shared:
                blocking += 1  # a shared policy that passes is never counted: its attachments may be other organizations'
                passing_names.append(policy_name(policy))

        total = len(live) + len(shared)
        summary = {"totalPolicies": total, "sharedPoliciesAttached": len(shared), "deletedPolicies": deleted,
                   "unreadablePolicies": unreadable, "policiesInUse": in_use, "policiesBlockingThreats": blocking,
                   "policiesMissingThreatCategories": len(failing) + len(shared_failing),
                   "policiesNotAttached": len(idle_names), "failingPolicies": [entry[0] for entry in failing[:10]],
                   "missingCategoryCounts": missing_tally}
        result = {CRITERIA_KEY: None, "totalPolicies": total, "policiesInUse": in_use,
                  "policiesBlockingThreats": blocking}

        def failure_lines(entries):
            return [entry[0] + " (does not block " + ", ".join(entry[1]) + ")" for entry in entries]

        def idle_finding():
            if not idle_names:
                return []
            return [str(len(idle_names)) + " policies are attached to nothing and were not judged: " + listed(idle_names, 10)]

        if failing:
            result[CRITERIA_KEY] = False
            findings = ["Policy '" + entry[0] + "' is attached to " + entry[2] + " and does not block " + ", ".join(entry[1])
                        for entry in failing[:10]]
            if len(failing) > 10:
                findings.append(str(len(failing) - 10) + " more failing policies not listed")
            if passing_names:
                findings.append(str(len(passing_names)) + " policies in use already block all three: " + listed(passing_names, 10))
            findings = findings + idle_finding()
            recommendations = []
            for entry in failing[:5]:
                recommendations.append("In DNSFilter open policy '" + entry[0] + "' and block " + ", ".join(entry[1])
                                       + "; it is attached to " + entry[2] + ", so those clients and networks are unprotected against them")
            if len(failing) > 5:
                recommendations.append("Repeat for the other " + str(len(failing) - 5) + " failing policies")
            return create_response(
                result=result,
                validation=validation,
                fail_reasons=[str(len(failing)) + " of " + str(in_use) + " DNSFilter policies in use do not block every core threat category: " + listed(failure_lines(failing), 5)],
                recommendations=recommendations,
                input_summary=summary,
                additional_findings=findings
            )

        if total == 0:
            return not_measured("DNSFilter policies could not be measured: every policy returned is deleted or an unattached shared policy", "all_deleted",
                                input_summary=summary)
        if shared_failing:
            # A shared (global) policy's attachments can belong to other organizations: its failure is not this organization's False.
            return not_measured("A DNSFilter shared policy that is attached to something does not block every core threat category ("
                                + listed(failure_lines(shared_failing), 3) + ") and its attachments cannot be shown to be this organization's", "shared_failing",
                                input_summary=summary)
        if unreadable:
            # A True needs every in-use policy read: one we could not read might be the one that fails.
            return not_measured("DNSFilter policies could not be measured: " + str(unreadable)
                                + " policy record(s) carry no readable category list or do not say what they are attached to", "format",
                                input_summary=summary)

        if in_use == 0 and len(shared) > 0:
            # Only shared policies are attached: their attachments cannot be shown to be this organization's.
            return not_measured("No policy of this organization is attached to anything, and a shared policy is: its attachments cannot be shown to be this organization's", "shared_only",
                                input_summary=summary)

        if in_use == 0:
            result[CRITERIA_KEY] = False
            return create_response(
                result=result,
                validation=validation,
                fail_reasons=["None of the " + str(total) + " live DNSFilter policies (" + listed(idle_names, 5) + ") is attached to a network, roaming client, schedule or collection, so no policy filters any traffic"],
                recommendations=["In DNSFilter, attach a policy that blocks Malware, Phishing and Botnet to your networks and roaming clients (for example by assigning policy '"
                                 + (idle_names[0] if idle_names else "unnamed") + "' to them)"],
                input_summary=summary,
                additional_findings=idle_finding()
            )

        result[CRITERIA_KEY] = True
        return create_response(
            result=result,
            validation=validation,
            pass_reasons=["All " + str(in_use) + " DNSFilter policies in use (" + listed(passing_names, 5) + ") block Malware, Phishing and Botnet"],
            input_summary=summary,
            additional_findings=["Policies in use: " + listed(passing_names, 10)] + idle_finding()
        )

    except Exception as e:
        validation = {"status": "error", "errors": [], "warnings": []}
        return not_measured("Transformation error: " + str(e), "format",
                            transformation_errors=[str(e)])
