import os
import sys
import unittest


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patch_advisory import build_patch_advisory


def opatch(status, patch_id, release, description):
    return {
        "patches": [{"patchId": "100", "description": description}],
        "recommendation": {
            "status": status,
            "latestPatchId": patch_id,
            "latestRelease": release,
            "recommendationScope": "component",
            "components": ["OIG"],
        },
    }


class PatchAdvisoryTests(unittest.TestCase):
    def test_aggregates_behind_current_and_unknown_profiles(self):
        environments = [
            {"id": "behind", "name": "Behind Profile"},
            {"id": "current", "name": "Current Profile"},
            {"id": "unknown", "name": "Awaiting Collection"},
        ]
        snapshots = {
            "behind": {"productMetrics": {"oig": {"opatch": opatch("updates_recommended", "200", "November SPB", "October Stack Patch Bundle")}}},
            "current": {"productMetrics": {"oig": {"opatch": opatch("latest", "200", "November SPB", "November Stack Patch Bundle")}}},
            "unknown": {"productMetrics": {}},
        }

        result = build_patch_advisory(environments, snapshots)

        self.assertEqual(result["status"], "warning")
        self.assertEqual(result["behindCount"], 1)
        self.assertEqual(result["currentCount"], 1)
        self.assertEqual(result["unknownCount"], 1)
        self.assertEqual(result["unknownEnvironments"][0]["environmentId"], "unknown")
        self.assertEqual(result["unknownEnvironments"][0]["verificationCode"], "not_collected")
        self.assertEqual(result["behindEnvironments"][0]["environmentId"], "behind")
        self.assertIn("October Stack Patch Bundle", result["behindEnvironments"][0]["currentLevel"])
        self.assertEqual(result["behindEnvironments"][0]["recommendedLevel"], "200 - November SPB")

    def test_deduplicates_shared_oracle_home_recommendations(self):
        shared = opatch("updates_recommended", "300", "December SPB", "November Stack Patch Bundle")
        result = build_patch_advisory(
            [{"id": "mixed", "name": "Mixed Profile"}],
            {"mixed": {"productMetrics": {"oig": {"opatch": shared}, "weblogic": {"opatch": shared}}}},
        )

        self.assertEqual(result["behindCount"], 1)
        self.assertEqual(len(result["behindEnvironments"][0]["recommendations"]), 1)
        self.assertEqual(len(result["latestLevels"]), 1)

    def test_mixed_current_and_unknown_product_data_is_unknown(self):
        current = opatch("latest", "400", "December SPB", "December Stack Patch Bundle")
        unknown = opatch("unknown", "500", "December Bundle Patch", "Base installation")
        result = build_patch_advisory(
            [{"id": "mixed", "name": "Mixed Profile"}],
            {"mixed": {"productMetrics": {"oig": {"opatch": current}, "oid": {"opatch": unknown}}}},
        )

        self.assertEqual(result["currentCount"], 0)
        self.assertEqual(result["unknownCount"], 1)
        self.assertEqual(result["environments"][0]["status"], "unknown")
        self.assertEqual(result["environments"][0]["verificationCode"], "not_collected")

    def test_down_environment_explains_that_patch_level_cannot_be_verified(self):
        result = build_patch_advisory(
            [{"id": "down", "name": "Down Profile"}],
            {"down": {"generatedAt": "2026-12-07T13:00:00-0700", "status": "down", "server": {"reachable": False}, "productMetrics": {}}},
        )

        unknown = result["unknownEnvironments"][0]
        self.assertEqual(unknown["verificationCode"], "down")
        self.assertIn("could not be verified", unknown["verificationMessage"])


if __name__ == "__main__":
    unittest.main()
