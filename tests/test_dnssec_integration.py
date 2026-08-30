import os
import unittest

from app import dnssec


@unittest.skipUnless(os.getenv("DNSSEC_INTEGRATION") == "1", "Integration tests require network and DNSSEC_INTEGRATION=1")
class DNSSECIntegrationTests(unittest.TestCase):
    def test_valid_domain(self):
        # Known DNSSEC-signed domain
        res = dnssec.validate_dnssec("ietf.org", resolvers=["1.1.1.1"], timeout=5)
        self.assertEqual(res.status, dnssec.ValidationStatus.VALID)

    def test_unsigned_domain(self):
        # example.com is DNSSEC-signed when queried through Cloudflare and returns
        # AD=SET with an RRSIG. Use a live domain that is actually unsigned for
        # this resolver to test the UNSIGNED classification without assumptions.
        res = dnssec.validate_dnssec("google.com", resolvers=["1.1.1.1"], timeout=5)
        self.assertEqual(res.status, dnssec.ValidationStatus.UNSIGNED)


if __name__ == "__main__":
    unittest.main()
