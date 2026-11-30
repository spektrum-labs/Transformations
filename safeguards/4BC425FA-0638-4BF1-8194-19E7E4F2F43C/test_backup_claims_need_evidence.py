"""A pass needs evidence for the claim the key makes, not for a neighbouring fact.

* isBackupLoggingEnabled: a backup existing is not logging; the getBackups body has no logging data.
* isSAMLEnforced: a valid SAML provider is "configured"; enforcement needs password sign-in to be ruled out.
* isBackupEnabledForCriticalSystems: one backup is not every system; the instance list is the population.
* isBackupImmutable: a pass from the first page of vaults says nothing about the vaults on later pages.

Bodies are synthetic, shaped like the parsed AWS XML/JSON Integration-Service returns.
"""
import importlib.util
import os
import unittest
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location("ev_" + name, os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECENT = (datetime.utcnow() - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
OLD = (datetime.utcnow() - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def auto(identifier, status="active", region="us-east-1"):
    return {"DBInstanceIdentifier": identifier, "BackupRetentionPeriod": "7", "Status": status, "Region": region}


def automated(*items):
    items = [auto(i) if isinstance(i, str) else i for i in items]
    return {"DescribeDBInstanceAutomatedBackupsResponse": {"DescribeDBInstanceAutomatedBackupsResult": {
        "DBInstanceAutomatedBackups": {"DBInstanceAutomatedBackup": items} if items else None}}}


def snap(identifier, status="available", created=None):
    return {"DBInstanceIdentifier": identifier, "SnapshotType": "manual", "Status": status,
            "SnapshotCreateTime": created or RECENT}


def snapshots(*items, marker=None):
    items = [snap(i) if isinstance(i, str) else i for i in items]
    result = {"DBSnapshots": {"DBSnapshot": items} if items else None}
    if marker:
        result["Marker"] = marker
    return {"DescribeDBSnapshotsResponse": {"DescribeDBSnapshotsResult": result}}


def instances(*items, marker=None, single=False):
    group = {"DBInstance": (items[0] if single else list(items))} if items else None
    result = {"DBInstances": group}
    if marker:
        result["Marker"] = marker
    return {"DescribeDBInstancesResponse": {"DescribeDBInstancesResult": result}}


def db(identifier, retention=0, status="available", critical=None, **extra):
    tags = {"Tag": {"Key": "critical", "Value": critical}} if critical else None
    item = {"DBInstanceIdentifier": identifier, "BackupRetentionPeriod": str(retention),
            "DBInstanceStatus": status, "TagList": tags}
    item.update(extra)
    return item


def body(**sections):
    full = {"dbBackups": automated(), "dbManualSnapshots": snapshots(),
            "volumeSnapshots": {"DescribeSnapshotsResponse": {"snapshotSet": None}}}
    full.update(sections)
    return {"result": full}


class Verdicts(unittest.TestCase):
    def verdict(self, name, key, payload):
        out = load(name).transform(payload)
        value = out["transformedResponse"][key]
        status = out["additionalInfo"]["dataCollection"]["status"]
        # None must always reach the evaluator as not evaluated, with a reason.
        if value is None:
            self.assertEqual(status, "error")
            self.assertTrue(out["additionalInfo"]["dataCollection"]["errors"])
        else:
            self.assertEqual(status, "success")
        return value


class BackupLogging(Verdicts):
    def test_backups_existing_is_not_logging(self):
        payload = body(dbBackups=automated("db-a"), dbManualSnapshots=snapshots("db-a", "db-a"))
        self.assertIsNone(self.verdict("is_backup_logging_enabled", "isBackupLoggingEnabled", payload))

    def test_no_backups_is_not_a_logging_fail_either(self):
        self.assertIsNone(self.verdict("is_backup_logging_enabled", "isBackupLoggingEnabled", body()))


class SamlEnforced(Verdicts):
    def providers(self, *valid_until):
        members = [{"Arn": "arn:aws:iam::000000000000:saml-provider/p%d" % n, "ValidUntil": v}
                   for n, v in enumerate(valid_until)]
        return {"ListSAMLProvidersResponse": {"ListSAMLProvidersResult": {"SAMLProviderList": {"member": members}}}}

    def test_a_valid_provider_is_configured_not_enforced(self):
        out = load("issamlenforced").transform(self.providers("2124-01-01T00:00:00Z", "2020-01-01T00:00:00Z"))
        self.assertIsNone(out["transformedResponse"]["isSAMLEnforced"])
        self.assertEqual(out["additionalInfo"]["evaluation"]["passReasons"], [])
        self.assertIn("credential report", out["additionalInfo"]["dataCollection"]["errors"][0])

    def test_only_expired_providers_is_a_fail(self):
        self.assertIs(self.verdict("issamlenforced", "isSAMLEnforced", self.providers("2020-01-01T00:00:00Z")), False)

    def test_no_provider_is_not_measured(self):
        none = {"ListSAMLProvidersResponse": {"ListSAMLProvidersResult": {"SAMLProviderList": None}}}
        self.assertIsNone(self.verdict("issamlenforced", "isSAMLEnforced", none))

    def test_provider_without_a_readable_valid_until_is_not_measured(self):
        for value in ("", "not-a-date", None):
            with self.subTest(valid_until=value):
                payload = self.providers("2020-01-01T00:00:00Z", value)
                self.assertIsNone(self.verdict("issamlenforced", "isSAMLEnforced", payload))


class CriticalSystems(Verdicts):
    NAME, KEY = "is_backup_enabled_for_critical_systems", "isBackupEnabledForCriticalSystems"

    def run_transform(self, **sections):
        return self.verdict(self.NAME, self.KEY, body(**sections))

    def test_no_instance_list_is_not_measured_even_with_backups(self):
        self.assertIsNone(self.run_transform(dbBackups=automated("db-a")))

    def test_every_instance_covered_passes(self):
        self.assertIs(self.run_transform(dbBackups=automated("db-a", "db-c"), dbManualSnapshots=snapshots("db-b"),
                               dbInstances=instances(db("db-a", 7), db("db-b", 0), db("db-c", 1))), True)

    def test_retention_alone_is_not_evidence_of_a_backup(self):
        # a readable but empty automated-backup list and no snapshot: retention is config, not a backup
        self.assertIs(self.run_transform(dbInstances=instances(db("db-a", 7))), False)
        self.assertIs(self.run_transform(dbBackups=automated("db-other"), dbInstances=instances(db("db-a", 7))), False)
        self.assertIs(self.run_transform(dbBackups=automated("db-a"), dbInstances=instances(db("db-a", 7))), True)

    def test_retention_with_both_backup_reads_denied_is_not_evaluated(self):
        denied = {"Error": {"Code": "AccessDenied"}}
        inst = instances(db("db-a", 7))
        self.assertIsNone(self.run_transform(dbBackups=denied, dbManualSnapshots=denied, dbInstances=inst))
        # a manual-snapshot read cannot stand in for the automated-backups read
        self.assertIsNone(self.run_transform(dbBackups=denied, dbManualSnapshots=snapshots(), dbInstances=inst))
        # empty automated list plus a denied snapshot read: no backup shown, and one may sit in the unread snapshots
        self.assertIsNone(self.run_transform(dbManualSnapshots=denied, dbInstances=inst))
        self.assertIs(self.run_transform(dbBackups=automated("db-a"), dbManualSnapshots=denied, dbInstances=inst), True)
        # ...but a recent manual snapshot of the instance still covers it when the automated read is denied
        self.assertIs(self.run_transform(dbBackups=denied, dbManualSnapshots=snapshots("db-a"), dbInstances=inst), True)

    def test_automated_backup_must_be_active_and_in_region(self):
        arn = "arn:aws:rds:us-east-1:000000000000:db:db-a"
        self.assertIs(self.run_transform(dbBackups=automated(auto("db-a", status="retained")),
                               dbInstances=instances(db("db-a", 7))), False)
        self.assertIs(self.run_transform(dbBackups=automated(auto("db-a", region="eu-west-1")),
                               dbInstances=instances(db("db-a", 7, DBInstanceArn=arn))), False)
        self.assertIs(self.run_transform(dbBackups=automated(auto("db-a", status="available")),
                               dbInstances=instances(db("db-a", 7, DBInstanceArn=arn))), True)

    def test_failed_or_stale_snapshot_does_not_cover(self):
        self.assertIs(self.run_transform(dbManualSnapshots=snapshots(snap("db-a", status="failed")),
                               dbInstances=instances(db("db-a", 0))), False)
        self.assertIs(self.run_transform(dbManualSnapshots=snapshots(snap("db-a", created=OLD)),
                               dbInstances=instances(db("db-a", 0))), False)

    def test_future_snapshot_does_not_cover(self):
        future = (datetime.utcnow() + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        self.assertIs(self.run_transform(dbManualSnapshots=snapshots(snap("db-a", created=future)),
                               dbInstances=instances(db("db-a", 0))), False)

    def test_automated_backup_still_creating_is_not_measured_not_failed(self):
        creating = automated(auto("db-a", status="creating"), "db-b")
        self.assertIsNone(self.run_transform(dbBackups=creating, dbInstances=instances(db("db-a", 7), db("db-b", 7))))
        # another instance with a real gap is still a fail
        self.assertIs(self.run_transform(dbBackups=creating, dbInstances=instances(db("db-a", 7), db("db-b", 7), db("db-c", 0))), False)

    def test_arn_or_resource_id_wins_over_a_reused_identifier(self):
        mine = "arn:aws:rds:us-east-1:000000000000:db:db-a"
        other = "arn:aws:rds:us-east-1:000000000000:db:db-a-old"
        backup = auto("db-a")
        backup["DBInstanceArn"] = other
        self.assertIs(self.run_transform(dbBackups=automated(backup), dbInstances=instances(db("db-a", 7, DBInstanceArn=mine))), False)
        backup["DBInstanceArn"] = mine
        backup["DBInstanceIdentifier"] = "renamed"
        self.assertIs(self.run_transform(dbBackups=automated(backup), dbInstances=instances(db("db-a", 7, DBInstanceArn=mine))), True)
        by_resource = auto("x")
        by_resource["DbiResourceId"] = "db-RES1"
        self.assertIs(self.run_transform(dbBackups=automated(by_resource),
                               dbInstances=instances(db("db-a", 7, DbiResourceId="db-RES1"))), True)

    def test_missing_identifiers_are_skipped_not_matched(self):
        nameless_backup = {"BackupRetentionPeriod": "7", "Status": "active"}
        nameless_db = {"BackupRetentionPeriod": "7", "DBInstanceStatus": "available"}
        # a nameless backup never matches a nameless instance as "None" == "None"
        self.assertIsNone(self.run_transform(dbBackups=automated(nameless_backup), dbInstances=instances(nameless_db)))
        # a nameless instance beside a covered one blocks the pass
        self.assertIsNone(self.run_transform(dbBackups=automated("db-a"), dbInstances=instances(db("db-a", 7), nameless_db)))

    def test_replicas_and_cluster_members_are_out_of_scope(self):
        replica = db("db-r", 0, ReadReplicaSourceDBInstanceIdentifier="db-a")
        member = db("db-m", 0, DBClusterIdentifier="cluster-1", Engine="aurora-postgresql")
        out = load(self.NAME).transform(body(dbBackups=automated("db-a"),
                                             dbInstances=instances(db("db-a", 7), replica, member)))
        self.assertIs(out["transformedResponse"][self.KEY], True)
        summary = out["additionalInfo"]["transformation"]["inputSummary"]
        self.assertEqual((summary["excludedReadReplicas"], summary["excludedClusterMembers"]), (1, 1))
        self.assertIsNone(self.run_transform(dbInstances=instances(member)))

    def test_tag_matching_trims_and_ignores_case(self):
        tagged = db("db-crit", 7)
        tagged["TagList"] = {"Tag": [{"Key": " Critical ", "Value": " TRUE"}, {"Key": "env", "Value": "prod"}]}
        self.assertIs(self.run_transform(dbBackups=automated("db-crit"), dbInstances=instances(tagged, db("db-scratch", 0))), True)
        tagged["BackupRetentionPeriod"] = "0"
        self.assertIs(self.run_transform(dbBackups=automated("db-crit"), dbInstances=instances(tagged, db("db-other", 7))), False)

    def test_single_dict_instance_and_tag(self):
        self.assertIs(self.run_transform(dbInstances=instances(db("db-a", 0, critical="true"), single=True)), False)
        self.assertIs(self.run_transform(dbBackups=automated("db-a"),
                                         dbInstances=instances(db("db-a", 7, critical="true"), single=True)), True)

    def test_paged_instance_list(self):
        self.assertIsNone(self.run_transform(dbInstances=instances(db("db-a", 7), marker="next")))
        # untagged uncovered instance: the tagged set may be on a later page
        self.assertIsNone(self.run_transform(dbInstances=instances(db("db-a", 0), marker="next")))
        # a tagged critical instance on the read page with no backup is a fail whatever the later pages hold
        self.assertIs(self.run_transform(dbInstances=instances(db("db-a", 0, critical="true"), marker="next")), False)

    def test_uncovered_instance_with_unread_snapshot_pages_or_section_is_not_measured(self):
        self.assertIsNone(self.run_transform(dbManualSnapshots=snapshots("db-z", marker="next"), dbInstances=instances(db("db-b", 0))))
        payload = body(dbInstances=instances(db("db-b", 0)))
        payload["result"]["dbManualSnapshots"] = {"Error": {"Code": "AccessDenied"}}
        self.assertIsNone(self.verdict(self.NAME, self.KEY, payload))

    def test_deleting_excluded_stopped_kept_and_no_fallback_to_all(self):
        self.assertIs(self.run_transform(dbBackups=automated("db-a"),
                                         dbInstances=instances(db("db-a", 7), db("db-gone", 0, status="deleting"))), True)
        self.assertIs(self.run_transform(dbBackups=automated("db-a"),
                                         dbInstances=instances(db("db-a", 7), db("db-off", 0, status="stopped"))), False)
        # the only critical instance is being deleted: the scope is empty, not "every instance"
        self.assertIsNone(self.run_transform(dbInstances=instances(db("db-crit", 7, status="deleting", critical="true"),
                                                         db("db-other", 0))))
        self.assertIsNone(self.run_transform(dbInstances=instances()))

    def test_connector_raw_response_wrapper_is_read(self):
        self.assertIs(self.run_transform(dbInstances={"licensePurchased": True, "rawResponse": instances(db("db-a", 0))}), False)


class TypesScheduled(Verdicts):
    NAME, KEY = "is_backup_types_scheduled", "isBackupTypesScheduled"

    def test_absent_or_unreadable_section_is_not_measured(self):
        payload = body()
        del payload["result"]["dbBackups"]
        self.assertIsNone(self.verdict(self.NAME, self.KEY, payload))
        no_result = body(dbBackups={"DescribeDBInstanceAutomatedBackupsResponse": {}})
        self.assertIsNone(self.verdict(self.NAME, self.KEY, no_result))
        garbled = body(dbBackups={"DescribeDBInstanceAutomatedBackupsResponse": {
            "DescribeDBInstanceAutomatedBackupsResult": {"DBInstanceAutomatedBackups": "x"}}})
        self.assertIsNone(self.verdict(self.NAME, self.KEY, garbled))

    def test_readable_empty_list_is_a_fail(self):
        self.assertIs(self.verdict(self.NAME, self.KEY, body()), False)
        self.assertIs(self.verdict(self.NAME, self.KEY, body(dbBackups=automated("db-a"))), True)


class ImmutablePartialPage(Verdicts):
    NAME, KEY = "is_backup_immutable", "isBackupImmutable"
    LOCKED = {"BackupVaultName": "v1", "Locked": True, "LockDate": 1600000000, "NumberOfRecoveryPoints": 3}
    UNLOCKED = {"BackupVaultName": "v2", "Locked": False, "NumberOfRecoveryPoints": 3}

    def test_pass_on_a_partial_page_is_not_measured(self):
        self.assertIs(self.verdict(self.NAME, self.KEY, {"BackupVaultList": [self.LOCKED]}), True)
        out = load(self.NAME).transform({"BackupVaultList": [self.LOCKED], "NextToken": "t"})
        self.assertIsNone(out["transformedResponse"][self.KEY])
        self.assertIsNone(out["transformedResponse"]["vaultsJudged"])
        self.assertIsNone(out["transformedResponse"]["vaultsNotImmutable"])

    def test_no_judged_vault_on_a_partial_page_is_not_measured(self):
        empty = {"BackupVaultName": "v0", "NumberOfRecoveryPoints": 0}
        self.assertIs(self.verdict(self.NAME, self.KEY, {"BackupVaultList": [empty]}), False)
        self.assertIsNone(self.verdict(self.NAME, self.KEY, {"BackupVaultList": [empty], "NextToken": "t"}))

    def test_fail_on_a_partial_page_is_still_a_fail(self):
        payload = {"BackupVaultList": [self.LOCKED, self.UNLOCKED], "NextToken": "t"}
        self.assertIs(self.verdict(self.NAME, self.KEY, payload), False)


if __name__ == "__main__":
    unittest.main()
