"""
Transformation: isBackupEnabledForCriticalSystems
Vendor: AWS
Category: Backups / Compliance

Checks that every RDS instance in scope has a backup. The scope is the instances tagged critical=true
when any instance carries that tag, otherwise every RDS instance that is not being deleted. An instance
is covered when its BackupRetentionPeriod is above 0 (automated backups on) or a backup or snapshot of it
is in the dbBackups or dbManualSnapshots sections.

The instance list comes from a DescribeDBInstances response in the dbInstances section. Without one there
is no population to judge, so the answer is None (not measured): a backup existing for some database says
nothing about the others. An uncovered instance is False, unless backup or snapshot pages were left
unread (a Marker) or a section was not read, in which case it is None. A pass also needs every instance
page read.
"""

import json
from datetime import datetime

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


def instance_list(data):
    """(instances, more pages) from the dbInstances DescribeDBInstances section; (None, False) when it was not read.
    The section may be the describe response itself or the connector's {"rawResponse": ...} wrapper of it."""
    section = data.get("dbInstances") if isinstance(data, dict) else None
    if isinstance(section, dict) and "DescribeDBInstancesResponse" not in section:
        section = section.get("rawResponse")
    resp = section.get("DescribeDBInstancesResponse") if isinstance(section, dict) else None
    result = resp.get("DescribeDBInstancesResult") if isinstance(resp, dict) else None
    if not isinstance(result, dict):
        return None, False
    group = result.get("DBInstances")
    items = group.get("DBInstance") if isinstance(group, dict) else group
    if items is None:
        items = []
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list):
        return None, False
    return [i for i in items if isinstance(i, dict)], bool(result.get("Marker"))


def is_tagged_critical(instance):
    # shortcut: only the tag critical=true (any case) marks the critical set; widen if customers use another tag.
    tags = instance.get("TagList")
    tags = tags.get("Tag") if isinstance(tags, dict) else tags
    if isinstance(tags, dict):
        tags = [tags]
    for tag in tags if isinstance(tags, list) else []:
        if isinstance(tag, dict) and str(tag.get("Key") or "").lower() == "critical" \
                and str(tag.get("Value") or "").lower() == "true":
            return True
    return False


def not_measured(validation, reason):
    return create_response(
        result={CRITERIA_KEY: None},
        validation=validation,
        api_errors=[reason],
        fail_reasons=["Not measured: " + reason],
        recommendations=["Add a DescribeDBInstances read (dbInstances) to this check's workflow, and confirm the "
                         "AWS credential can call the RDS describe APIs."]
    )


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
        backups_truncated = bool(auto_res.get("Marker")) if isinstance(auto_res, dict) else False
        auto_list = []
        if isinstance(auto_group, dict) and "DBInstanceAutomatedBackup" in auto_group:
            entry = auto_group["DBInstanceAutomatedBackup"]
            auto_list = entry if isinstance(entry, list) else [entry]
        elif isinstance(auto_group, list):
            auto_list = auto_group

        # Manual snapshots
        man_resp = db_manual_snapshots.get("DescribeDBSnapshotsResponse", {})
        man_res = man_resp.get("DescribeDBSnapshotsResult", {})
        backups_truncated = backups_truncated or (bool(man_res.get("Marker")) if isinstance(man_res, dict) else False)
        man_group = man_res.get("DBSnapshots") or {}
        man_group = man_group.get("DBSnapshot", []) if isinstance(man_group, dict) else man_group
        manual_list = man_group if isinstance(man_group, list) else [man_group] if isinstance(man_group, dict) else []

        instances, instances_truncated = instance_list(data)
        if instances is None:
            return not_measured(validation, "The response has no DescribeDBInstances list (dbInstances), so there is no "
                                            "set of systems to check backups against")

        active = [i for i in instances if str(i.get("DBInstanceStatus") or "").lower() not in ("deleting", "deleted")]
        tagged = [i for i in active if is_tagged_critical(i)]
        scope = tagged if tagged else active
        if not scope:
            return not_measured(validation, "The DescribeDBInstances list holds no RDS instance to check")

        backed = [str(b.get("DBInstanceIdentifier")) for b in auto_list + manual_list if isinstance(b, dict)]
        uncovered = [str(i.get("DBInstanceIdentifier") or "unknown") for i in scope
                     if to_int(i.get("BackupRetentionPeriod")) <= 0 and str(i.get("DBInstanceIdentifier")) not in backed]
        summary = {
            "instancesInScope": len(scope),
            "scope": "tagged critical" if tagged else "all active RDS instances",
            "instancesWithoutBackup": len(uncovered),
            "automatedBackupCount": len(auto_list),
            "manualSnapshotCount": len(manual_list)
        }

        if uncovered:
            if unread or backups_truncated:
                return not_measured(validation, "%d instance(s) show no backup in what was read, but backup or snapshot "
                                                "pages were not read, so a backup may exist" % len(uncovered))
            fail_reasons.append("No backup found for %d of %d RDS instance(s) in scope: %s"
                                % (len(uncovered), len(scope), ", ".join(uncovered)))
            recommendations.append("Enable automated backups (retention above 0 days) for every critical RDS instance")
            return create_response(result={criteriaKey: False}, validation=validation, fail_reasons=fail_reasons,
                                   recommendations=recommendations, input_summary=summary)

        if instances_truncated:
            return not_measured(validation, "Only the first page of RDS instances was returned (Marker), so the "
                                            "instances on later pages were not checked")

        pass_reasons.append("All %d RDS instance(s) in scope (%s) have a backup" % (len(scope), summary["scope"]))
        return create_response(result={criteriaKey: True}, validation=validation, pass_reasons=pass_reasons,
                               input_summary=summary)

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            fail_reasons=[f"Transformation error: {str(e)}"]
        )
