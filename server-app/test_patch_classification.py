import json
import pathlib
import unittest

from collector import (
    DEFAULT_FMW_PATCH_BASELINES,
    build_fmw_patch_recommendation,
    patch_category,
    patch_presentation_classification,
    standalone_directory_recommendation_scope,
)


class PatchClassificationTests(unittest.TestCase):
    def test_packaged_patch_catalog_copies_are_identical(self):
        app_catalog = pathlib.Path(__file__).resolve().parent / "patch_catalog.json"
        config_catalog = app_catalog.parent.parent / "config" / "patch_catalog.json"
        app_payload = json.loads(app_catalog.read_text(encoding="utf-8"))
        self.assertEqual(app_payload, json.loads(config_catalog.read_text(encoding="utf-8")))
        self.assertEqual(DEFAULT_FMW_PATCH_BASELINES, app_payload["families"])
        self.assertEqual(app_payload["catalogVersion"], "2026.12")
        self.assertEqual(app_payload["families"]["12c"]["latestPatch"]["patchId"], "40390705")
        self.assertEqual(app_payload["families"]["14c"]["latestPatch"]["patchId"], "40410673")

    def assert_security(self, description, label):
        result = patch_presentation_classification(description)
        self.assertEqual(result["patchGroup"], "security")
        self.assertEqual(result["patchGroupLabel"], label)

    def test_weblogic_psu_is_security(self):
        self.assert_security(
            "WLS PATCH SET UPDATE 12.2.1.4.260514",
            "WebLogic PSU",
        )

    def test_explicit_security_update_is_security(self):
        self.assert_security(
            "PERL SECURITY PATCH UPDATE 12.2.1.4.260120",
            "Security Update",
        )

    def test_spu_is_security(self):
        self.assert_security(
            "WEBLOGIC SAMPLES SPU 12.2.1.4.240416",
            "Security Patch Update",
        )

    def test_third_party_bundle_is_security_platform(self):
        self.assert_security(
            "FMW THIRDPARTY BUNDLE PATCH 12.2.1.4.260317",
            "Security Platform Update",
        )

    def test_product_bundle_remains_product(self):
        result = patch_presentation_classification("OAM BUNDLE PATCH 12.2.1.4.260527")
        self.assertEqual(result["patchGroup"], "product")
        self.assertEqual(result["patchGroupLabel"], "Product / Component")

    def test_older_installed_patch_and_latest_recommendation_share_one_row(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [
                    {
                        "patchId": "38156117",
                        "description": "WLS PATCH SET UPDATE 12.2.1.4.250706",
                        "appliedOn": "2025-07-16",
                    }
                ],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "12.2.1.4.0"}],
            },
            {"products": {"oam": True}},
            "/refresh/home/mwoam",
        )

        wls_rows = [
            row
            for row in recommendation["comparisonRows"]
            if patch_category("{0} {1}".format(row.get("description") or "", row.get("recommendation") or "")) == "WLS"
        ]
        self.assertEqual(len(wls_rows), 1)
        self.assertEqual(wls_rows[0]["patchId"], "38156117")
        self.assertEqual(wls_rows[0]["recommendationStatus"], "recommended")

    def test_missing_members_do_not_create_redundant_table_rows(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [
                    {
                        "patchId": "38156117",
                        "description": "WLS PATCH SET UPDATE 12.2.1.4.250706",
                        "appliedOn": "2025-07-16",
                    }
                ],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "12.2.1.4.0"}],
            },
            {"products": {"oam": True}},
            "/refresh/home/mwoam",
        )

        self.assertEqual(len(recommendation["comparisonRows"]), 1)
        self.assertGreater(len(recommendation["missingPatches"]), 1)
        self.assertNotIn("Not installed", [row.get("description") for row in recommendation["comparisonRows"]])

    def test_december_catalog_and_superseded_generic_one_off(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [{"patchId": "39904932", "description": "One-off", "appliedOn": "2026-09-08"}],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "14.1.2.1.0"}],
            },
            {"products": {"oig": True}},
            "/opt/oracle/IAM14c",
        )

        self.assertEqual(recommendation["latestPatchId"], "40410673")
        self.assertEqual(recommendation["comparisonRows"][0]["recommendationStatus"], "recommended")
        self.assertIn("40068276", recommendation["comparisonRows"][0]["recommendation"])

    def test_november_12c_spb_is_behind_december(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [{"patchId": "40229393", "description": "IDM STACK PATCH BUNDLE 12.2.1.4.261026", "appliedOn": "2026-11-22"}],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "12.2.1.4.0"}],
            },
            {"products": {"oam": True}},
            "/opt/oracle/middleware12c",
        )

        self.assertEqual(recommendation["status"], "updates_recommended")
        self.assertEqual(recommendation["latestPatchId"], "40390705")
        self.assertIn("December 2026", recommendation["latestRelease"])
        self.assertIn("40390705", {item["patchId"] for item in recommendation["missingPatches"]})
        self.assertIn("40390705", recommendation["comparisonRows"][0]["recommendation"])

    def test_december_12c_spb_is_authoritative_and_has_no_missing_members(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [{"patchId": "40390705", "description": "IDM STACK PATCH BUNDLE 12.2.1.4.261202", "appliedOn": "2026-12-20"}],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "12.2.1.4.0"}],
            },
            {"products": {"oam": True}},
            "/opt/oracle/middleware12c",
        )

        self.assertEqual(recommendation["status"], "latest")
        self.assertEqual(recommendation["latestPatchId"], "40390705")
        self.assertEqual(recommendation["missingPatches"], [])
        self.assertEqual(recommendation["comparisonRows"][0]["recommendation"], "Latest")

    def test_november_14c_spb_is_behind_december_even_with_wrapper_patch(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [{
                    "patchId": "40292916",
                    "description": "IDM STACK PATCH BUNDLE 14.1.2.1.261112 (Patch 40292916) (Patch 40293129)",
                    "appliedOn": "2026-11-24",
                }],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "14.1.2.1.0"}],
            },
            {"products": {"oig": True}},
            "/opt/oracle/IAM14c",
        )

        self.assertEqual(recommendation["status"], "updates_recommended")
        self.assertEqual(recommendation["latestPatchId"], "40410673")
        self.assertIn("40410673", {item["patchId"] for item in recommendation["missingPatches"]})
        self.assertIn("December 2026", recommendation["latestRelease"])

    def test_december_14c_spb_is_latest_even_when_inventory_lists_wrapper_patch(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [{
                    "patchId": "40410673",
                    "description": "IDM STACK PATCH BUNDLE 14.1.2.1.261205 (Patch 40410673)",
                    "appliedOn": "2026-12-20",
                }],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "14.1.2.1.0"}],
            },
            {"products": {"oig": True}},
            "/opt/oracle/IAM14c",
        )

        self.assertEqual(recommendation["status"], "latest")
        self.assertEqual(recommendation["latestPatchId"], "40410673")
        self.assertEqual(recommendation["missingPatches"], [])
        self.assertIn("December 2026", recommendation["latestRelease"])

    def test_newer_installed_spb_overrides_stale_catalog_without_false_warning(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [{
                    "patchId": "40999999",
                    "description": "IDM STACK PATCH BUNDLE 14.1.2.1.261210",
                    "appliedOn": "2026-12-15",
                }],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "14.1.2.1.0"}],
            },
            {"products": {"oig": True}},
            "/opt/oracle/IAM14c",
        )

        self.assertEqual(recommendation["status"], "latest")
        self.assertEqual(recommendation["latestPatchId"], "40999999")
        self.assertEqual(recommendation["missingPatches"], [])

    def test_duplicate_category_updates_are_shown_once(self):
        recommendation = build_fmw_patch_recommendation(
            {
                "patches": [
                    {"patchId": "11111111", "description": "WLS PATCH SET UPDATE 14.1.2.0.250101"},
                    {"patchId": "22222222", "description": "WLS PATCH SET UPDATE 14.1.2.0.250202"},
                ],
                "versions": [{"key": "Oracle Fusion Middleware", "value": "14.1.2.1.0"}],
            },
            {"products": {"oig": True}},
            "/opt/oracle/IAM14c",
        )

        recommended = [row for row in recommendation["comparisonRows"] if row["recommendationStatus"] == "recommended"]
        self.assertEqual(len(recommended), 1)
        self.assertIn("40205408", recommended[0]["recommendation"])
        self.assertEqual(recommendation["comparisonRows"][1]["recommendation"], "-")

    def test_standalone_oud_uses_bundle_patch_even_if_profile_enables_weblogic(self):
        opatch = {
            "patches": [{"patchId": "39761493", "description": "OUD BUNDLE PATCH 12.2.1.4.260721 - AUG BP"}],
            "distributions": ["Oracle Unified Directory 12.2.1.4.0", "OPatch 13.9.4.2.17"],
            "products": [],
        }
        scope = standalone_directory_recommendation_scope(opatch, "oud")
        recommendation = build_fmw_patch_recommendation(
            opatch,
            {"oud": {"weblogicEnabled": True}},
            "/opt/oracle/DIR12c",
            components=["OUD"],
            recommendation_scope=scope,
        )

        self.assertEqual(scope, "product_bundle")
        self.assertEqual(recommendation["status"], "latest")
        self.assertEqual(recommendation["latestPatchId"], "39761493")
        self.assertEqual(recommendation["latestRelease"], "OUD BUNDLE PATCH 12.2.1.4.260721 - AUG BP")
        self.assertFalse(recommendation["stackPatchBundleApplicable"])
        self.assertIn("Stack Patch Bundles are not applicable", recommendation["message"])
        self.assertNotIn("latest 12c patch level", recommendation["message"])

    def test_oud_with_weblogic_distribution_uses_spb_scope(self):
        opatch = {
            "patches": [{"patchId": "39761493", "description": "OUD BUNDLE PATCH 12.2.1.4.260721 - AUG BP"}],
            "distributions": ["Oracle Unified Directory 12.2.1.4.0", "Oracle WebLogic Server 12.2.1.4.0"],
            "products": [],
        }
        scope = standalone_directory_recommendation_scope(opatch, "oud")
        recommendation = build_fmw_patch_recommendation(
            opatch,
            {},
            "/opt/oracle/middleware",
            components=["OUD"],
            recommendation_scope=scope,
        )

        self.assertEqual(scope, "component")
        self.assertEqual(recommendation["latestPatchId"], "40390705")
        self.assertTrue(recommendation["stackPatchBundleApplicable"])

    def test_standalone_oid_uses_oid_bundle_patch(self):
        opatch = {
            "patches": [{"patchId": "40323485", "description": "OID BUNDLE PATCH 12.2.1.4.261118"}],
            "distributions": ["Oracle Internet Directory 12.2.1.4.0"],
            "products": [],
        }
        recommendation = build_fmw_patch_recommendation(
            opatch,
            {},
            "/opt/oracle/OID12c",
            components=["OID"],
            recommendation_scope=standalone_directory_recommendation_scope(opatch, "oid"),
        )

        self.assertEqual(recommendation["status"], "latest")
        self.assertEqual(recommendation["latestPatchId"], "40323485")
        self.assertEqual(recommendation["recommendationScope"], "product_bundle")


if __name__ == "__main__":
    unittest.main()
