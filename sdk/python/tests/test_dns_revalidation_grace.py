"""DNS revalidation grace configuration."""

import unittest

from microsandbox.types import Network


class DnsExpiryGraceTests(unittest.TestCase):
    def test_explicit_zero_reaches_the_network_config(self):
        config = Network(dns_expiry_grace_secs=0)._to_dict()

        self.assertEqual(config["dns_expiry_grace_secs"], 0)
