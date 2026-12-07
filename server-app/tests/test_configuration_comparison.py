import os
import sys
import unittest


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from configuration_comparison import build_comparison, comparison_products, comparison_targets


class ConfigurationComparisonTests(unittest.TestCase):
    def setUp(self):
        self.environments = [
            {
                "id": "mixed-a",
                "name": "Mixed A",
                "environmentType": "oud",
                "products": {"oud": True, "oig": True, "weblogic": True},
                "server": {"host": "mixed-a.example.com"},
                "oud": {"instanceHome": "/oud/a"},
                "oig": {"oracleHome": "/oig/a"},
            },
            {
                "id": "oud-b",
                "name": "OUD B",
                "environmentType": "oud",
                "products": {"oud": True, "weblogic": True},
                "server": {"host": "oud-b.example.com"},
                "oud": {"instanceHome": "/oud/b"},
            },
            {
                "id": "oig-c",
                "name": "OIG C",
                "environmentType": "oig",
                "products": {"oig": True, "weblogic": True},
                "server": {"host": "oig-c.example.com"},
                "oig": {"oracleHome": "/oig/c"},
            },
        ]
        self.snapshots = {
            "mixed-a": {
                "productMetrics": {
                    "oud": {"javaVersion": "17", "opatch": {"version": "13.9"}},
                    "oig": {"schema": "DEV_OIM"},
                },
                "server": {"clusterNodes": [{"name": "Admin A", "host": "mixed-a.example.com"}]},
            },
            "oud-b": {"productMetrics": {"oud": {"javaVersion": "17", "opatch": {"version": "13.9"}}}},
            "oig-c": {"productMetrics": {"oig": {"schema": "QA_OIM"}}},
        }

    def test_targets_expose_products_and_only_weblogic_nodes(self):
        targets = comparison_targets(self.environments, self.snapshots)
        self.assertEqual(
            [item["id"] for item in targets if "oud" in item["products"]],
            ["env:mixed-a", "env:oud-b"],
        )
        self.assertTrue(all(item["products"] == ["weblogic"] for item in targets if item["kind"] == "clusterNode"))
        products = {item["id"]: item for item in comparison_products(targets)}
        self.assertEqual(products["oud"]["profileCount"], 2)
        self.assertTrue(products["oud"]["comparable"])

    def test_comparison_contains_only_selected_product(self):
        result = build_comparison(
            self.environments,
            self.snapshots,
            "env:mixed-a",
            ["env:oud-b"],
            "oud",
        )
        paths = [row["path"].lower() for row in result["sections"]["product"]["rows"]]
        self.assertTrue(any("javaversion" in path for path in paths))
        self.assertFalse(any("oig" in path for path in paths))

    def test_different_product_and_deleted_target_are_rejected(self):
        for target_id in ("env:oig-c", "env:deleted"):
            with self.subTest(target_id=target_id):
                with self.assertRaisesRegex(ValueError, "OUD"):
                    build_comparison(
                        self.environments,
                        self.snapshots,
                        "env:mixed-a",
                        [target_id],
                        "oud",
                    )


if __name__ == "__main__":
    unittest.main()
