"""isBackupEnabledForCriticalSystems judges database and hypervisor backup sets only.

Druva has no criticality tag. A set is critical by backupsetType (database or hypervisor workload) or
by a delimited SQL, MSSQL, ORA, ORACLE, DB or HANA token in its name. Other sets never decide the
verdict, and a report with no critical set is not measured. Synthetic data only.
"""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("druva_crit_scope", os.path.join(HERE, "isbackupenabledforcriticalsystems.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

KEY = "isBackupEnabledForCriticalSystems"


def report(rows):
    return {"data": rows, "lastSyncTimestamp": "2026-10-06T00:00:00Z", "filters": {}}


def row(name, enabled="Yes", set_type="Azure VM", backupset=None):
    r = {"resourceName": name, "backupEnabled": enabled, "backupsetType": set_type}
    if backupset is not None:
        r["backupset"] = backupset
    return r


def judge(rows):
    out = mod.transform(report(rows))
    return out["transformedResponse"], out["additionalInfo"]


class CriticalScope(unittest.TestCase):
    def test_disabled_non_critical_sets_do_not_fail_the_check(self):
        result, info = judge([row("app-sql-01"), row("web-01", "No"), row("share-a", "No", "NAS")])
        self.assertIs(result[KEY], True)
        self.assertEqual(result["criticalResourcesReported"], 1)
        self.assertEqual(result["resourcesNotBackupEnabled"], 2)
        self.assertEqual(info["dataCollection"]["status"], "success")

    def test_a_disabled_database_server_fails_and_is_named(self):
        result, info = judge([row("app-sql-01"), row("erp-ora-02", "No"), row("web-01")])
        self.assertIs(result[KEY], False)
        self.assertEqual(result["criticalResourcesNotBackupEnabledSample"], ["erp-ora-02"])
        self.assertIn("erp-ora-02", info["evaluation"]["failReasons"][0])

    def test_workload_type_makes_a_set_critical_whatever_its_name(self):
        for set_type in ["MS-SQL", "Oracle", "SAP HANA", "VMware", "Hyper-V", "Nutanix AHV"]:
            with self.subTest(set_type=set_type):
                result, _ = judge([row("host-01", "No", set_type)])
                self.assertIs(result[KEY], False)
                self.assertEqual(result["criticalMatchedByType"], 1)

    def test_name_tokens_must_be_delimited(self):
        critical = ["app-sql-01", "SQL01", "ora_02", "db3", "hr.hana.prod", "mssql-7", "fin-oracle"]
        not_critical = ["mysqlapp", "orange-fs", "dbadmin-share", "sqlite-cache", "adobe", "hanaford"]
        for name in critical:
            with self.subTest(name=name):
                self.assertEqual(mod.critical_match(row(name, set_type="NAS")), "name")
        for name in not_critical:
            with self.subTest(name=name):
                self.assertIsNone(mod.critical_match(row(name, set_type="NAS")))

    def test_backupset_name_is_used_when_resource_name_is_missing(self):
        result, _ = judge([{"backupset": "dump-db-01", "backupEnabled": "No", "backupsetType": "NAS"}])
        self.assertIs(result[KEY], False)

    def test_no_critical_set_is_not_measured_not_a_fallback_to_all_sets(self):
        result, info = judge([row("web-01"), row("share-a", "No", "NAS")])
        self.assertIsNone(result[KEY])
        self.assertEqual(info["dataCollection"]["status"], "error")
        self.assertTrue(info["dataCollection"]["errors"])

    def test_enabled_value_is_trimmed_and_case_insensitive(self):
        result, _ = judge([row("app-sql-01", " yes "), row("app-sql-02", "YES")])
        self.assertIs(result[KEY], True)

    def test_sample_is_capped_at_ten(self):
        result, info = judge([row("app-sql-%02d" % i, "No") for i in range(12)])
        self.assertIs(result[KEY], False)
        self.assertEqual(result["criticalResourcesNotBackupEnabled"], 12)
        self.assertEqual(len(result["criticalResourcesNotBackupEnabledSample"]), 10)
        self.assertIn("and more", info["evaluation"]["failReasons"][0])


if __name__ == "__main__":
    unittest.main()
