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

    def test_name_rules(self):
        critical = ["app-sql-01", "SQL01", "sqlserver01", "sqlsrv", "PRDSQL01", "SRV01SQL", "sql2019std",
                    "fin-oracle", "oracle19c", "hanadb", "SAPHANA", "hr-hana-prod", "mssql-7",
                    "ora_02", "ora12c", "fin-ora-01", "db3", "corp\\db01", "HOST\\SQLEXPRESS", "share/db",
                    "corp.local\\SQL01", "\\\\sql01.corp.local\\data", "corp.local/db02"]
        not_critical = ["orange-fs", "dbadmin-share", "adobe", "web01.db.corp.local", "app01.ora.example",
                        "file-share-01", ""]
        for name in critical:
            with self.subTest(name=name):
                self.assertEqual(mod.critical_match(row(name, set_type="NAS")), "name")
        for name in not_critical:
            with self.subTest(name=name):
                self.assertIsNone(mod.critical_match(row(name, set_type="NAS")))

    def test_standalone_short_tokens_are_critical_by_design(self):
        # Accepted noise: a non-database host named like one counts. It can only add a failure, never a pass.
        for name in ["ora-laptop", "print-db-backup"]:
            with self.subTest(name=name):
                self.assertEqual(mod.critical_match(row(name, set_type="NAS")), "name")

    def test_non_database_types_are_not_critical_by_type(self):
        for set_type in ["NAS", "Azure VM", "Files", "Azure Files", "SharePoint", "Office 365", "Windows File Server", ""]:
            with self.subTest(set_type=set_type):
                self.assertIsNone(mod.critical_match(row("web-01", set_type=set_type)))
        self.assertIsNone(mod.critical_match({"resourceName": "web-01", "backupEnabled": "No"}))

    def test_type_match_ignores_case(self):
        for set_type in ["vmware", "VMWARE", "ms-sql"]:
            with self.subTest(set_type=set_type):
                self.assertEqual(mod.critical_match(row("host-01", set_type=set_type)), "type")

    def test_backupset_name_counts_even_when_resource_name_does_not(self):
        result, info = judge([row("WIN-AB12CD", "No", "Files", backupset="Oracle-Archive"), row("app-sql-01")])
        self.assertIs(result[KEY], False)
        self.assertIn("WIN-AB12CD", info["evaluation"]["failReasons"][0])

    def test_only_type_matched_critical_sets_enabled_passes_despite_other_disabled_sets(self):
        result, _ = judge([row("host-01", "Yes", "Hyper-V"), row("share-a", "No", "NAS")])
        self.assertIs(result[KEY], True)
        self.assertEqual(result["criticalMatchedByType"], 1)

    def test_paged_report_cannot_pass_but_a_proven_failure_stands(self):
        paged = report([row("app-sql-01")])
        paged["nextPageToken"] = "next"
        out = mod.transform(paged)
        self.assertIsNone(out["transformedResponse"][KEY])
        self.assertEqual(out["additionalInfo"]["dataCollection"]["status"], "error")
        paged_fail = report([row("app-sql-01", "No")])
        paged_fail["nextPageToken"] = "next"
        self.assertIs(mod.transform(paged_fail)["transformedResponse"][KEY], False)
        last_page = report([row("app-sql-01")])
        last_page["nextPageToken"] = ""
        self.assertIs(mod.transform(last_page)["transformedResponse"][KEY], True)

    def test_drilled_row_list_carries_no_page_token(self):
        # Pins the limit: the bare row list has no nextPageToken, so the paging guard cannot run on it.
        # Integration-Service pages the report before the transform sees it.
        self.assertIs(mod.transform([row("app-sql-01")])["transformedResponse"][KEY], True)

    def test_runs_in_the_production_sandbox(self):
        import sys
        sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "tools"))
        try:
            import restricted_sandbox
        except ImportError:
            self.skipTest("RestrictedPython not installed")
        with open(os.path.join(HERE, "isbackupenabledforcriticalsystems.py")) as f:
            namespace = restricted_sandbox.load(f.read())
        out = namespace["transform"](report([row("PRDSQL01", "No"), row("share-a", "No", "NAS")]))
        self.assertIs(out["transformedResponse"][KEY], False)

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
