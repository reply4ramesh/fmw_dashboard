import unittest

from notification_alerts import build_attention_center
from notification_store import DEFAULT_NOTIFICATION_SETTINGS


class AttentionCenterTests(unittest.TestCase):
    def settings(self):
        return {
            "eventTypes": dict(DEFAULT_NOTIFICATION_SETTINGS["eventTypes"]),
            "thresholds": dict(DEFAULT_NOTIFICATION_SETTINGS["thresholds"]),
        }

    def test_aggregates_thresholds_certificates_and_profiles(self):
        environments = [
            {"id": "oig-prod", "name": "OIG Production"},
            {"id": "oud-prod", "name": "OUD Production"},
        ]
        snapshots = {
            "oig-prod": {
                "status": "critical",
                "server": {
                    "reachable": True,
                    "uptime": {"cpuBreakdown": {"idlePercent": 3}},
                    "memory": {"usedPercent": 93},
                },
                "productMetrics": {
                    "weblogic": {"stuckThreadCount": 5},
                    "oig": {
                        "certificates": [
                            {"alias": "identity", "status": "expired", "expiresAt": "2026-12-01", "daysRemaining": -5}
                        ]
                    },
                },
            },
            "oud-prod": {
                "status": "warning",
                "server": {"reachable": False, "error": "SSH timed out"},
                "productMetrics": {},
            },
        }

        result = build_attention_center(environments, snapshots, self.settings())
        event_types = {item["eventType"] for item in result["alerts"]}

        self.assertIn("cpu", event_types)
        self.assertIn("memory", event_types)
        self.assertIn("stuckThreads", event_types)
        self.assertIn("certificate", event_types)
        self.assertIn("serverUnreachable", event_types)
        self.assertEqual(2, result["summary"]["profiles"])
        self.assertGreaterEqual(result["summary"]["critical"], 5)
        self.assertEqual("critical", result["alerts"][0]["severity"])

    def test_reports_collector_failure_without_snapshot_metrics(self):
        result = build_attention_center(
            [{"id": "profile-1", "name": "Profile 1"}],
            {"profile-1": {"job": {"status": "failed", "error": "Remote command failed"}}},
            self.settings(),
        )

        self.assertEqual(1, result["summary"]["total"])
        self.assertEqual("collectorFailure", result["alerts"][0]["eventType"])
        self.assertEqual("Remote command failed", result["alerts"][0]["detail"])

    def test_healthy_profile_has_no_attention_items(self):
        result = build_attention_center(
            [{"id": "profile-1", "name": "Profile 1"}],
            {"profile-1": {"status": "healthy", "server": {"reachable": True}}},
            self.settings(),
        )

        self.assertEqual({"total": 0, "critical": 0, "warning": 0, "profiles": 0}, result["summary"])


if __name__ == "__main__":
    unittest.main()
