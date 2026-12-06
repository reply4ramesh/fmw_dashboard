import unittest

from collector import parse_ohs_configuration
from config_store import normalize_environment, products_for_environment_type, serialize_environment


class OhsCollectionTests(unittest.TestCase):
    def test_ohs_is_standalone_product(self):
        products = products_for_environment_type("ohs")
        self.assertTrue(products["ohs"])
        self.assertFalse(products["weblogic"])

    def test_ohs_profile_round_trip(self):
        environment = normalize_environment({
            "name": "Web Tier",
            "environmentType": "ohs",
            "products": {"ohs": True},
            "server": {"host": "ohs.example.com", "username": "oracle"},
            "ohs": {
                "oracleHome": "/u01/oracle/ohs_home",
                "domainHome": "/u01/oracle/config/domains/ohs_domain",
                "componentName": "ohs1",
            },
        })
        self.assertEqual(environment["ohs"]["componentName"], "ohs1")
        self.assertIn("httpd", environment["serverMetrics"]["processMatchers"])
        public = serialize_environment(environment)
        self.assertEqual(public["ohs"]["oracleHome"], "/u01/oracle/ohs_home")

    def test_parses_tuning_ssl_and_weblogic_plugin_directives(self):
        parsed = parse_ohs_configuration([{
            "path": "/domain/config/fmwconfig/components/OHS/ohs1/httpd.conf",
            "content": """
Listen 7777
KeepAlive On
MaxKeepAliveRequests 200
<Location /oam>
  WebLogicCluster oam1.example.com:14100,oam2.example.com:14100
  DynamicServerList ON
</Location>
SSLEngine On
SSLProtocol TLSv1.2 TLSv1.3
""",
        }])
        by_name = {row["name"]: row for row in parsed["directives"]}
        self.assertEqual(by_name["Listen"]["value"], "7777")
        self.assertEqual(by_name["KeepAlive"]["value"], "On")
        self.assertEqual(by_name["WebLogicCluster"]["section"], "Location /oam")
        self.assertEqual(by_name["SSLProtocol"]["value"], "TLSv1.2 TLSv1.3")

    def test_parses_node_manager_mpm_property(self):
        parsed = parse_ohs_configuration([{
            "path": "/domain/config/fmwconfig/components/OHS/ohs.plugins.nodemanager.properties",
            "content": "OHS.MPM=event\nUnrelated.Property=ignored",
        }])
        self.assertEqual(parsed["directives"], [{
            "name": "OHS.MPM",
            "value": "event",
            "section": "Node Manager",
            "source": "/domain/config/fmwconfig/components/OHS/ohs.plugins.nodemanager.properties",
        }])


if __name__ == "__main__":
    unittest.main()
