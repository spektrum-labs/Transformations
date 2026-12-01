"""
Transformation: isBackupEnabledForCriticalSystems
Vendor: AWS
Category: Backups / Compliance

Checks that every RDS instance in scope has a backup, from a DescribeDBInstances list in the dbInstances
section. Without one there is no population to judge, so the answer is None (not measured).

Scope. Out of scope, each with its own counter: instances being deleted (deleting/deleted; stopped stays in),
read replicas (ReadReplicaSourceDBInstanceIdentifier set) and cluster members (DBClusterIdentifier set:
Aurora, DocumentDB, Neptune back up at cluster level, which is not read). When any listed instance carries the
tag critical=true (key and value trimmed, any case) the scope is the tagged instances only, and it never falls
back to all instances: a tagged set with nothing left in scope is None. Otherwise the scope is every in-scope
instance. An instance with no DBInstanceIdentifier, DbiResourceId or DBInstanceArn cannot be matched to a
backup: it is skipped and blocks a pass. An empty scope is None.

Coverage. Backups match an instance by DbiResourceId, else DBInstanceArn, when both sides carry it, else by
DBInstanceIdentifier. An instance is covered when
  * BackupRetentionPeriod is above 0 and a matching automated backup in the instance's region has Status available
    or active (other-region entries are ignored). Retention alone is configuration, not evidence: a readable but
    empty automated-backup list does not cover the instance; or
  * a matching manual snapshot has Status available and was created within the last 30 days.

Verdict. An uncovered instance is False, except None when a section was left unread (the backup may be there).
A partial list never passes: when the instance, backup or snapshot list has unread pages (a Marker left in
the body, its paginationStats entry says paginationTruncated, or a top-level paginationTruncated that no
paginationStats entry explains), the answer is None with dataCollection.errorCode "partial_read". The one
exception is a sound fail: only the instance list is partial, the critical tag decided the scope, and an
instance on a page that was read has no backup in the complete backup and snapshot lists: that stays False.
"""

import json
from datetime import datetime, timedelta

#: The criterion this file answers; a None value is reported as not measured.
CRITERIA_KEY = "isBackupEnabledForCriticalSystems"


def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for _ in range(3):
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
                    recommendations=None, input_summary=None, transformation_errors=None, api_errors=None, additional_findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    # Not measured is read off the criterion's value, so every path that leaves it None -- the
    # except branch included -- reaches Token-Service as not evaluated rather than as a gap.
    measured = result.get(CRITERIA_KEY) is not None
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {
                "status": "success" if measured else "error",
                "errors": [] if measured else (api_errors or fail_reasons or transformation_errors
                                               or ["The response could not answer this check, so it was not evaluated."])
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
                "transformationId": "isBackupEnabledForCriticalSystems",
                "vendor": "AWS",
                "category": "Backups"
            }
        }
    }


#: The getBackups workflow sections this check reads, each with the describe response it must carry.
SECTIONS = (("dbBackups", "DescribeDBInstanceAutomatedBackupsResponse"),
            ("dbManualSnapshots", "DescribeDBSnapshotsResponse"))


def unread_sections(data, sections):
    """The workflow sections that did not come back as a describe response: absent, null or an error
    envelope. A reading that lacks one of them has not looked at that kind of backup."""
    if not isinstance(data, dict):
        return [name for name, response in sections]
    return [name for name, response in sections
            if not (isinstance(data.get(name), dict) and isinstance(data[name].get(response), dict))]

def to_int(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def text(value):
    """A non-empty string, else None: an absent identifier is never compared as the text "None"."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def as_list(value):
    if isinstance(value, dict):
        return [value]
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def ids_of(item):
    return {"resource": text(item.get("DbiResourceId")), "arn": text(item.get("DBInstanceArn")),
            "name": text(item.get("DBInstanceIdentifier"))}


def same_instance(a, b):
    for field in ("resource", "arn", "name"):
        if a[field] and b[field]:
            return a[field] == b[field]
    return False


def arn_region(arn):
    parts = arn.split(":") if arn else []
    return parts[3] if len(parts) > 5 and parts[3] else None


def parse_time(value):
    """ISO 8601 (AWS returns UTC) to a naive UTC datetime, or None; no strptime in the sandbox."""
    try:
        v = str(value).strip()
        date_part, time_part = v[:19].split("T")
        y, mo, d = [int(x) for x in date_part.split("-")]
        h, mi, se = [int(x) for x in time_part.split(":")]
        return datetime(y, mo, d, h, mi, se)
    except (ValueError, AttributeError, TypeError):
        return None


def instance_list(data):
    """The instances from the dbInstances DescribeDBInstances section, or None when it was not read.
    The section may be the describe response itself or the connector's {"rawResponse": ...} wrapper of it."""
    section = data.get("dbInstances") if isinstance(data, dict) else None
    if isinstance(section, dict) and "DescribeDBInstancesResponse" not in section:
        section = section.get("rawResponse")
    resp = section.get("DescribeDBInstancesResponse") if isinstance(section, dict) else None
    result = resp.get("DescribeDBInstancesResult") if isinstance(resp, dict) else None
    if not isinstance(result, dict):
        return None
    group = result.get("DBInstances")
    items = group.get("DBInstance") if isinstance(group, dict) else group
    if items is None:
        items = []
    if not isinstance(items, (list, dict)):
        return None
    return as_list(items)


#: Each list this check reads, with the path of the cursor AWS leaves when more pages exist.
PAGED = (("dbInstances", ("DescribeDBInstancesResponse", "DescribeDBInstancesResult", "Marker")),
         ("dbBackups", ("DescribeDBInstanceAutomatedBackupsResponse", "DescribeDBInstanceAutomatedBackupsResult", "Marker")),
         ("dbManualSnapshots", ("DescribeDBSnapshotsResponse", "DescribeDBSnapshotsResult", "Marker")))


def partial_lists(data):
    """The lists read only in part. Integration-Service marks a cut-off paged read (reportPagination) with
    paginationStats.<key>.paginationTruncated and a top-level paginationTruncated; an unpaged read keeps the
    vendor's Marker. A top-level flag with no paginationStats entry to explain it counts against every list."""
    if not isinstance(data, dict):
        return []
    stats = data.get("paginationStats") if isinstance(data.get("paginationStats"), dict) else {}
    cut = [k for k, v in stats.items() if isinstance(v, dict) and v.get("paginationTruncated") is True]
    partial = []
    for name, path in PAGED:
        section = data.get(name)
        if isinstance(section, dict) and path[0] not in section and isinstance(section.get("rawResponse"), dict):
            section = section["rawResponse"]
        cursor = section
        for key in path:
            cursor = cursor.get(key) if isinstance(cursor, dict) else None
        if name in cut or cursor:
            partial.append(name)
    if data.get("paginationTruncated") is True and not cut:
        partial.append("paginationTruncated")
    return partial


def is_tagged_critical(instance):
    # shortcut: only the tag critical=true marks the critical set; widen if customers use another tag.
    tags = instance.get("TagList")
    tags = tags.get("Tag") if isinstance(tags, dict) else tags
    for tag in as_list(tags):
        if str(tag.get("Key") or "").strip().lower() == "critical" \
                and str(tag.get("Value") or "").strip().lower() == "true":
            return True
    return False


def not_measured(validation, reason, error_code=None):
    response = create_response(
        result={CRITERIA_KEY: None},
        validation=validation,
        api_errors=[reason],
        fail_reasons=["Not measured: " + reason],
        recommendations=["Nothing is needed from you; this is on Spektrum's side."] if error_code == "partial_read" else
                        ["Add a DescribeDBInstances read (dbInstances) to this check's workflow, and confirm the "
                         "AWS credential can call the RDS describe APIs."]
    )
    if error_code:
        response["additionalInfo"]["dataCollection"]["errorCode"] = error_code
    return response


def transform(input):
    criteriaKey = CRITERIA_KEY

    try:
        if isinstance(input, str):
            input = json.loads(input)
        elif isinstance(input, bytes):
            input = json.loads(input.decode("utf-8"))

        data, validation = extract_input(input)

        if validation.get("status") == "failed":
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                fail_reasons=["Input validation failed"]
            )

        pass_reasons = []
        fail_reasons = []
        recommendations = []

        unread = unread_sections(data, SECTIONS)
        db_backups = (data.get("dbBackups") or {}) if isinstance(data, dict) else {}
        db_manual_snapshots = (data.get("dbManualSnapshots") or {}) if isinstance(data, dict) else {}

        # Automated backups
        auto_resp = db_backups.get("DescribeDBInstanceAutomatedBackupsResponse", {})
        auto_res = auto_resp.get("DescribeDBInstanceAutomatedBackupsResult", {})
        auto_group = auto_res.get("DBInstanceAutomatedBackups", {})
        auto_list = []
        if isinstance(auto_group, dict) and "DBInstanceAutomatedBackup" in auto_group:
            entry = auto_group["DBInstanceAutomatedBackup"]
            auto_list = entry if isinstance(entry, list) else [entry]
        elif isinstance(auto_group, list):
            auto_list = auto_group

        # Manual snapshots
        man_resp = db_manual_snapshots.get("DescribeDBSnapshotsResponse", {})
        man_res = man_resp.get("DescribeDBSnapshotsResult", {})
        man_group = man_res.get("DBSnapshots") or {}
        man_group = man_group.get("DBSnapshot", []) if isinstance(man_group, dict) else man_group
        manual_list = man_group if isinstance(man_group, list) else [man_group] if isinstance(man_group, dict) else []

        instances = instance_list(data)
        if instances is None:
            return not_measured(validation, "The response has no DescribeDBInstances list (dbInstances), so there is no "
                                            "set of systems to check backups against")
        # A partial read never passes. An uncovered instance on a page that was read is still a sound failure when
        # the backup and snapshot lists are complete and the critical tag decided the scope (an unread instance page
        # can't change either); otherwise the backup may sit on an unread page, so the answer waits.
        partial = partial_lists(data)
        partial_msg = ("Only part of the %s list was read (more pages were left unread), so backup coverage is not "
                       "graded" % ", ".join(partial))

        unidentified = [i for i in instances if not any(ids_of(i).values())]
        listed = [i for i in instances if any(ids_of(i).values())]
        deleting = [i for i in listed if str(i.get("DBInstanceStatus") or "").strip().lower() in ("deleting", "deleted")]
        replicas = [i for i in listed if i not in deleting and text(i.get("ReadReplicaSourceDBInstanceIdentifier"))]
        members = [i for i in listed if i not in deleting and i not in replicas and text(i.get("DBClusterIdentifier"))]
        in_scope = [i for i in listed if i not in deleting and i not in replicas and i not in members]
        tagged_any = any(is_tagged_critical(i) for i in listed)
        scope = [i for i in in_scope if is_tagged_critical(i)] if tagged_any else in_scope
        summary = {
            "scope": "tagged critical" if tagged_any else "all in-scope RDS instances",
            "instancesInScope": len(scope),
            "excludedDeleting": len(deleting),
            "excludedReadReplicas": len(replicas),
            "excludedClusterMembers": len(members),
            "instancesWithoutIdentifier": len(unidentified),
        }
        if not scope and partial:
            return not_measured(validation, partial_msg, "partial_read")
        if not scope:
            return not_measured(validation, "No RDS instance is left in scope (%s) after excluding deleting instances, "
                                            "read replicas and cluster members" % summary["scope"])

        autos = [b for b in as_list(auto_list) if any(ids_of(b).values())]
        now = datetime.utcnow()
        snaps = [s for s in as_list(manual_list) if any(ids_of(s).values())
                 and str(s.get("Status") or "").strip().lower() == "available"
                 and parse_time(s.get("SnapshotCreateTime")) is not None
                 and timedelta(minutes=-5) <= now - parse_time(s.get("SnapshotCreateTime")) < timedelta(days=30)]

        pending = []  # retention is set but the only matching automated backup is still being created

        def covered(inst):
            mine = ids_of(inst)
            region = arn_region(mine["arn"])
            if to_int(inst.get("BackupRetentionPeriod")) > 0:
                # retention alone is config, not evidence: only a matching automated backup covers the instance
                creating = False
                for b in autos:
                    b_region = text(b.get("Region")) or arn_region(ids_of(b)["arn"])
                    if region and b_region and region != b_region:
                        continue
                    if same_instance(mine, ids_of(b)) and \
                            str(b.get("Status") or "").strip().lower() in ("available", "active"):
                        return True
                    if same_instance(mine, ids_of(b)) and str(b.get("Status") or "").strip().lower() == "creating":
                        creating = True
                if creating and not any(same_instance(mine, ids_of(sn)) for sn in snaps):
                    pending.append(inst)
                    return True
            return any(same_instance(mine, ids_of(sn)) for sn in snaps)

        uncovered = [i for i in scope if not covered(i)]
        summary["instancesWithoutBackup"] = len(uncovered)
        summary["automatedBackupCount"] = len(autos)
        summary["recentManualSnapshotCount"] = len(snaps)
        names = [ids_of(i)["name"] or ids_of(i)["arn"] or ids_of(i)["resource"] for i in uncovered]

        if uncovered:
            if partial and not (set(partial) <= {"dbInstances"} and tagged_any):
                return not_measured(validation, partial_msg, "partial_read")
            if unread:
                return not_measured(validation, "%d instance(s) show no backup in what was read, but %s was not read, "
                                                "so a backup may exist" % (len(uncovered), ", ".join(unread)))
            fail_reasons.append("No current backup found for %d of %d RDS instance(s) in scope: %s"
                                % (len(uncovered), len(scope), ", ".join(names)))
            recommendations.append("Make sure every critical RDS instance has a current automated backup (retention above 0 days and an available backup in its region) or a manual snapshot from the last 30 days")
            return create_response(result={criteriaKey: False}, validation=validation, fail_reasons=fail_reasons,
                                   recommendations=recommendations, input_summary=summary)

        if partial:
            return not_measured(validation, partial_msg, "partial_read")
        if pending:
            return not_measured(validation, "%d instance(s) have a backup retention but their automated backup is still "
                                            "being created, so a current backup is not yet shown" % len(pending))
        if unidentified:
            return not_measured(validation, "%d listed instance(s) carry no identifier, so their backups cannot be "
                                            "matched" % len(unidentified))

        pass_reasons.append("All %d RDS instance(s) in scope (%s) have a current backup" % (len(scope), summary["scope"]))
        return create_response(result={criteriaKey: True}, validation=validation, pass_reasons=pass_reasons,
                               input_summary=summary)

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            fail_reasons=[f"Transformation error: {str(e)}"]
        )
