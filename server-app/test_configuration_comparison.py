import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from configuration_comparison import build_comparison, comparison_targets
from environment_registry import get_global_defaults, save_global_defaults


class ConfigurationComparisonTests(unittest.TestCase):
    def setUp(self):
        self.environments = [
            {
                "id": "qa-a", "name": "QA OAM A", "environmentType": "oam",
                "products": {"oam": True, "weblogic": True},
                "server": {"host": "oam-a", "port": 22, "username": "oracle", "password": "hidden"},
                "weblogic": {"oracleHome": "/opt/oracle/iam", "domainHome": "/opt/domains/oam", "adminUrl": "t3://oam-a:7001"},
                "oam": {"oracleHome": "/opt/oracle/iam"},
            },
            {
                "id": "qa-b", "name": "QA OAM B", "environmentType": "oam",
                "products": {"oam": True, "weblogic": True},
                "server": {"host": "oam-b", "port": 22, "username": "oracle", "password": "hidden"},
                "weblogic": {"oracleHome": "/opt/oracle/iam", "domainHome": "/opt/domains/oam", "adminUrl": "t3://oam-b:7001"},
                "oam": {"oracleHome": "/opt/oracle/iam"},
            },
        ]
        self.snapshots = {
            "qa-a": {"server": {"actualHostname": "oam-a", "os": "OL9", "clusterNodes": [{"name": "Node 1", "host": "oam-a", "memory": {"totalMb": 16384}}]}, "productMetrics": {"oam": {"opatch": {"version": "13.9.4.2.24"}}}},
            "qa-b": {"server": {"actualHostname": "oam-b", "os": "OL9"}, "productMetrics": {"oam": {"opatch": {"version": "13.9.4.2.25"}}}},
        }

    def test_targets_include_profiles_and_discovered_cluster_nodes(self):
        targets = comparison_targets(self.environments, self.snapshots)
        self.assertEqual(["env:qa-a", "node:qa-a:0", "env:qa-b"], [item["id"] for item in targets])

    def test_group_comparison_separates_product_and_infrastructure(self):
        result = build_comparison(self.environments, self.snapshots, "env:qa-a", ["env:qa-b"])
        self.assertEqual(1, result["targetCount"])
        product_rows = result["sections"]["product"]["rows"]
        infrastructure_rows = result["sections"]["infrastructure"]["rows"]
        self.assertTrue(any(row["path"].endswith("opatch.version") and row["status"] == "different" for row in product_rows))
        self.assertTrue(any(row["path"].endswith("actualHostname") and row["status"] == "different" for row in infrastructure_rows))
        serialized = str(result).lower()
        self.assertNotIn("hidden", serialized)
        self.assertNotIn("password", serialized)

    def test_requires_baseline_and_distinct_target(self):
        with self.assertRaises(ValueError):
            build_comparison(self.environments, self.snapshots, "env:qa-a", ["env:qa-a"])

    def test_saved_group_persists_automatic_comparison_policy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = str(pathlib.Path(temp_dir) / "state.sqlite")
            saved = save_global_defaults(db_path, {"comparisons": {
                "automaticEnabled": True,
                "baselineId": "env:qa-a",
                "targetIds": ["env:qa-b", "node:qa-a:0"],
            }})
            self.assertTrue(saved["comparisons"]["automaticEnabled"])
            self.assertEqual("env:qa-a", saved["comparisons"]["baselineId"])
            self.assertEqual(["env:qa-b", "node:qa-a:0"], get_global_defaults(db_path)["comparisons"]["targetIds"])


if __name__ == "__main__":
    unittest.main()
