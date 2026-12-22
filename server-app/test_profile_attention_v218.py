import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parent


class ProfileAttentionV218Tests(unittest.TestCase):
    def test_profile_alerts_reuse_global_attention_destinations(self):
        source = (ROOT / "static" / "assets" / "app.js").read_text(encoding="utf-8")

        self.assertIn("function currentProfileAttentionAlertsV218()", source)
        self.assertIn("attentionDestinationV207(alert).section===section", source)
        self.assertIn('data-attention-environment=', source)
        self.assertIn('state.activeSection===\"env-server\"||state.activeSection===\"env-applications\"', source)

    def test_sidebar_and_page_receive_profile_alert_summaries(self):
        source = (ROOT / "static" / "assets" / "app.js").read_text(encoding="utf-8")
        styles = (ROOT / "static" / "assets" / "styles.css").read_text(encoding="utf-8")

        self.assertIn("renderProfileAttentionSidebarBadgesV218", source)
        self.assertIn("renderProfileAttentionPanelV218", source)
        self.assertIn("profile-attention-nav-badge", source)
        self.assertIn(".profile-attention-panel", styles)
        self.assertIn(".profile-attention-item", styles)

    def test_version_tracks_current_release(self):
        self.assertEqual("223", (ROOT / "VERSION").read_text(encoding="utf-8").strip())


if __name__ == "__main__":
    unittest.main()
