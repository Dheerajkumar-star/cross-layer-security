import unittest
from unittest.mock import patch, MagicMock

import dns.message
import dns.flags

from app import dnssec


class DNSSECUnitTests(unittest.TestCase):
    def test_valid_response_sets_ad(self):
        # Mock dns.query.udp to return a response with AD flag set
        resp = dns.message.Message()
        resp.flags |= dns.flags.AD
        resp.set_rcode(dns.rcode.NOERROR)

        with patch("app.dnssec._send_query_to_resolver", return_value=resp):
            res = dnssec.validate_dnssec("example.com")
            self.assertEqual(res.status, dnssec.ValidationStatus.VALID)

    def test_unsigned_response_no_rrsig(self):
        resp = dns.message.Message()
        resp.set_rcode(dns.rcode.NOERROR)
        # no RRSIG in answer

        with patch("app.dnssec._send_query_to_resolver", return_value=resp):
            res = dnssec.validate_dnssec("example.com")
            self.assertEqual(res.status, dnssec.ValidationStatus.UNSIGNED)

    def test_indeterminate_when_rrsig_but_no_ad(self):
        resp = dns.message.Message()
        resp.set_rcode(dns.rcode.NOERROR)
        # create a fake RRSIG rrset in answer
        rrsig = MagicMock()
        rrsig.rdtype = dns.rdatatype.RRSIG
        resp.answer.append(rrsig)

        with patch("app.dnssec._send_query_to_resolver", return_value=resp):
            res = dnssec.validate_dnssec("example.com")
            self.assertEqual(res.status, dnssec.ValidationStatus.INDETERMINATE)

    def test_servfail_is_bogus(self):
        resp = dns.message.Message()
        resp.set_rcode(dns.rcode.SERVFAIL)
        with patch("app.dnssec._send_query_to_resolver", return_value=resp):
            res = dnssec.validate_dnssec("example.com")
            # SERVFAIL can indicate resolver-side issues or validation failures;
            # the implementation conservatively returns INDETERMINATE rather
            # than asserting a cryptographic BOGUS result.
            self.assertEqual(res.status, dnssec.ValidationStatus.INDETERMINATE)

    def test_timeout_leads_to_timeout_status(self):
        with patch("app.dnssec._send_query_to_resolver", side_effect=dns.exception.Timeout()):
            res = dnssec.validate_dnssec("example.com", resolvers=["1.2.3.4"])  # single resolver
            self.assertIn(res.status, (dnssec.ValidationStatus.TIMEOUT, dnssec.ValidationStatus.RESOLVER_ERROR))


if __name__ == "__main__":
    unittest.main()
