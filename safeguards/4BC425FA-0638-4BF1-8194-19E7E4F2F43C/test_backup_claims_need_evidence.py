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

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location("ev_" + name, os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def automated(*ids):
    items = [{"DBInstanceIdentifier": i, "BackupRetentionPeriod": "7", "Status": "active"} for i in ids]
    return {"DescribeDBInstanceAutomatedBackupsResponse": {"DescribeDBInstanceAutomatedBackupsResult": {
        "DBInstanceAutomatedBackups": {"DBInstanceAutomatedBackup": items} if items else None}}}


def snapshots(*ids, marker=None):
    result = {"DBSnapshots": {"DBSnapshot": [{"DBInstanceIdentifier": i, "SnapshotType": "manual"} for i in ids]}
              if ids else None}
    if marker:
        result["Marker"] = marker
    return {"DescribeDBSnapshotsResponse": {"DescribeDBSnapshotsResult": result}}


def instances(*items, marker=None):
    result = {"DBInstances": {"DBInstance": list(items)} if items else None}
    if marker:
        result["Marker"] = marker
    return {"DescribeDBInstancesResponse": {"DescribeDBInstancesResult": result}}


def db(identifier, retention=0, status="available", critical=None):
    tags = {"Tag": [{"Key": "critical", "Value": critical}]} if critical else None
    return {"DBInstanceIdentifier": identifier, "BackupRetentionPeriod": str(retention),
            "DBInstanceStatus": status, "TagList": tags}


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


class CriticalSystems(Verdicts):
    NAME, KEY = "is_backup_enabled_for_critical_systems", "isBackupEnabledForCriticalSystems"

    def test_no_instance_list_is_not_measured_even_with_backups(self):
        self.assertIsNone(self.verdict(self.NAME, self.KEY, body(dbBackups=automated("db-a"))))

    def test_every_instance_covered_passes(self):
        payload = body(dbBackups=automated("db-a"), dbManualSnapshots=snapshots("db-b"),
                       dbInstances=instances(db("db-a", 7), db("db-b", 0), db("db-c", 1)))
        self.assertIs(self.verdict(self.NAME, self.KEY, payload), True)

    def test_one_backup_does_not_cover_another_instance(self):
        payload = body(dbBackups=automated("db-a"), dbInstances=instances(db("db-a", 7), db("db-b", 0)))
        out = load(self.NAME).transform(payload)
        self.assertIs(out["transformedResponse"][self.KEY], False)
        self.assertIn("db-b", out["additionalInfo"]["evaluation"]["failReasons"][0])

    def test_uncovered_instance_with_unread_snapshot_pages_is_not_measured(self):
        payload = body(dbManualSnapshots=snapshots("db-a", marker="next"), dbInstances=instances(db("db-b", 0)))
        self.assertIsNone(self.verdict(self.NAME, self.KEY, payload))

    def test_uncovered_instance_with_an_unread_section_is_not_measured(self):
        payload = body(dbInstances=instances(db("db-b", 0)))
        payload["result"]["dbManualSnapshots"] = {"Error": {"Code": "AccessDenied"}}
        self.assertIsNone(self.verdict(self.NAME, self.KEY, payload))

    def test_unread_instance_pages_block_a_pass_but_not_a_fail(self):
        covered = body(dbInstances=instances(db("db-a", 7), marker="next"))
        self.assertIsNone(self.verdict(self.NAME, self.KEY, covered))
        uncovered = body(dbInstances=instances(db("db-a", 0), marker="next"))
        self.assertIs(self.verdict(self.NAME, self.KEY, uncovered), False)

    def test_tagged_critical_set_is_the_scope_when_present(self):
        payload = body(dbInstances=instances(db("db-crit", 7, critical="true"), db("db-scratch", 0)))
        self.assertIs(self.verdict(self.NAME, self.KEY, payload), True)
        payload = body(dbInstances=instances(db("db-crit", 0, critical="TRUE"), db("db-other", 7)))
        self.assertIs(self.verdict(self.NAME, self.KEY, payload), False)

    def test_deleting_instances_and_empty_lists(self):
        payload = body(dbInstances=instances(db("db-a", 7), db("db-gone", 0, status="deleting")))
        self.assertIs(self.verdict(self.NAME, self.KEY, payload), True)
        self.assertIsNone(self.verdict(self.NAME, self.KEY, body(dbInstances=instances())))

    def test_connector_raw_response_wrapper_is_read(self):
        payload = body(dbInstances={"licensePurchased": True, "rawResponse": instances(db("db-a", 0))})
        self.assertIs(self.verdict(self.NAME, self.KEY, payload), False)


class ImmutablePartialPage(Verdicts):
    NAME, KEY = "is_backup_immutable", "isBackupImmutable"
    LOCKED = {"BackupVaultName": "v1", "Locked": True, "LockDate": 1600000000, "NumberOfRecoveryPoints": 3}
    UNLOCKED = {"BackupVaultName": "v2", "Locked": False, "NumberOfRecoveryPoints": 3}

    def test_pass_on_a_partial_page_is_not_measured(self):
        self.assertIs(self.verdict(self.NAME, self.KEY, {"BackupVaultList": [self.LOCKED]}), True)
        self.assertIsNone(self.verdict(self.NAME, self.KEY, {"BackupVaultList": [self.LOCKED], "NextToken": "t"}))

    def test_no_judged_vault_on_a_partial_page_is_not_measured(self):
        empty = {"BackupVaultName": "v0", "NumberOfRecoveryPoints": 0}
        self.assertIs(self.verdict(self.NAME, self.KEY, {"BackupVaultList": [empty]}), False)
        self.assertIsNone(self.verdict(self.NAME, self.KEY, {"BackupVaultList": [empty], "NextToken": "t"}))

    def test_fail_on_a_partial_page_is_still_a_fail(self):
        payload = {"BackupVaultList": [self.LOCKED, self.UNLOCKED], "NextToken": "t"}
        self.assertIs(self.verdict(self.NAME, self.KEY, payload), False)


if __name__ == "__main__":
    unittest.main()
